from dataclasses import replace
from hashlib import sha256

import pytest

from malweave.data.near_copy import (
    Executable,
    Section,
    Thresholds,
    compare,
    eligible_sections,
    fingerprint,
)
from malweave.data.near_copy_pilot import audit_pairs
from malweave.data.near_copy_scan import representatives, scan_row
from malweave.data.storage_io import DataError


class Tools:
    def tlsh_hash(self, data):
        return None

    def ssdeep_hash(self, data):
        return "96:ABCDEFG:ABCDEFG"

    def tlsh_diff(self, left, right):
        return 0 if left == right else 100

    def ssdeep_compare(self, left, right):
        return 90 if (left, right) in self.matches else 0

    matches = ()


RULE = Thresholds(30, 30, 70, 512)


def section(index, size, key, block=96):
    return Section(index, index * 20_000, size, 0x20, key, key, f"{block}:ABCDEFG{key}:ABCDEFG")


def executable(key, *sections, exe_sha256=None, tlsh=None):
    return Executable(
        key, exe_sha256 or key, sum(s.size for s in sections), tlsh, sections, "test"
    )


def test_scan_keeps_boundary_and_distinct_section_layouts_within_exact_group():
    a = executable("a", section(0, 800, "code"), tlsh="shared")
    a_copy = executable("b", section(1, 800, "code"), exe_sha256="a", tlsh="shared")
    a_layout = executable(
        "c", section(0, 700, "other"), section(1, 100, "tail"), exe_sha256="a", tlsh="shared"
    )
    boundary = executable("d", section(0, 800, "code"), section(1, 200, "tail"))
    outside = executable("e", section(0, 800, "code"), section(1, 201, "larger"))
    exact, views = representatives([a, a_copy, a_layout, boundary, outside])
    assert exact["a"] == ["a", "b", "c"]
    assert [view.source_sha256 for view in views] == ["a", "c", "d", "e"]
    counts, accepted = scan_row(
        views, [eligible_sections(view, RULE) for view in views], 0, RULE, Tools()
    )
    assert counts["compared"] == 1
    assert accepted == [compare(a, boundary, RULE, Tools())]


def test_scan_combines_tools_without_section_confirmation():
    left = replace(executable("a", section(0, 800, "a"), tlsh="stream"), stream_ssdeep="a")
    views = [left]
    for key, tlsh in (("b", "stream"), ("c", None), ("d", "stream"), ("e", None)):
        views.append(
            replace(executable(key, section(0, 1_000, key), tlsh=tlsh), stream_ssdeep=key)
        )
    views.append(replace(views[-1], size=1_001, source_sha256="f", exe_sha256="f"))
    tools = Tools()
    tools.matches = {("a", "c"), ("a", "d"), ("a", "f")}
    sections = [eligible_sections(view, RULE) for view in views]
    counts, edges = scan_row(views, sections, 0, RULE, tools, stream_ssdeep_or=True)
    assert counts["compared"] == 4
    assert counts["tlsh_only"] == counts["ssdeep_only"] == counts["both_tools"] == 1
    assert counts["outside_candidate_gate"] == 1
    assert [edge["right"] for edge in edges] == ["b", "c", "d"]
    assert compare(*views[:2], RULE, tools)["fuzzy"] != "accepted"


def test_coverage_boundary_is_required_in_both_pes_and_small_sections_count():
    left = executable("a", section(0, 8_000, "shared"), section(1, 2_000, "other"))
    edge = executable("b", section(0, 8_000, "shared"), section(1, 2_000, "different"))
    below = executable("b", *edge.sections, section(2, 1, "tiny"))
    accepted = compare(left, edge, RULE, Tools())
    assert accepted["section_candidate"] and not accepted["exe_candidate"]
    assert accepted["matched_bytes"] == 8_000
    assert accepted["fuzzy"] == "accepted"
    assert compare(below, left, RULE, Tools())["fuzzy"] == "not_confirmed"


def test_global_assignment_and_exact_edges_do_not_depend_on_tlsh():
    tools = Tools()
    a, b, c, d = (
        section(i, n, key)
        for i, (n, key) in enumerate(
            ((6_000, "a"), (5_000, "b"), (6_000, "c"), (5_000, "d")),
        )
    )
    tools.matches = {(x.ssdeep, y.ssdeep) for x, y in ((a, c), (a, d), (b, c))}
    left = executable("1", a, b, exe_sha256="same", tlsh="stream")
    right = executable("2", c, d, tlsh="stream")
    exact = executable("3", a, b, exe_sha256="same")
    pair = compare(right, left, RULE, tools)
    assert pair["exe_candidate"] and not pair["section_candidate"]
    assert pair["matched_bytes"] == 10_000  # Two 5,000-byte edges beat one 6,000-byte edge.
    report = audit_pairs({item.source_sha256: item for item in (left, right, exact)}, RULE, tools)
    assert report["groups"] == {"1": ["1", "2", "3"]}
    assert report["bridges"] == [["1", "2"], ["1", "3"]]
    assert compare(left, exact, Thresholds(0, 0, 70, 10_000), tools)["exact"]


def test_unavailable_ssdeep_is_distinct_from_below_threshold():
    left = executable("a", section(0, 1_000, "a"), tlsh="stream")
    right = executable("b", section(0, 1_000, "b", block=384), tlsh="stream")
    pair = compare(left, right, RULE, Tools())
    assert pair["fuzzy"] == "insufficient_evidence"
    assert pair["section_comparisons"][0]["unavailable_reason"] == "incompatible_block_sizes"


def test_fingerprint_recovers_sections_and_rejects_double_counting():
    payload = b"abcdef"
    audit = {
        "status": "success",
        "input_sha256": "source",
        "input_bytes": 200,
        "representation_sha256": sha256(payload).hexdigest(),
        "extracted_bytes": 6,
        "lief_version": "test",
        "sections": [],
    }
    for index, start in enumerate((120, 100)):
        audit["sections"].append(
            {
                "index": index,
                "effective_start": start,
                "effective_end": start + 3,
                "copied_bytes": 3,
                "output_offset": index * 3,
                "selected": True,
                "characteristics": 0x20,
            }
        )
    result = fingerprint(payload, audit, Tools())
    assert result.sections[0].sha256 == sha256(b"abc").hexdigest()
    audit["sections"][1].update(effective_start=122, effective_end=125)
    with pytest.raises(DataError, match="Overlapping"):
        fingerprint(payload, audit, Tools())
