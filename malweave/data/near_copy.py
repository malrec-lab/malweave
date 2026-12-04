"""E1.2 executable near-copy evidence for the VERA benchmark."""

from dataclasses import dataclass
from hashlib import sha256
from itertools import pairwise
from typing import Any

from malweave.data.storage_io import DataError


@dataclass(frozen=True)
class Thresholds:
    exe_tlsh: int
    section_tlsh: int
    ssdeep: int
    min_section_bytes: int

    def __post_init__(self):
        if min(self.exe_tlsh, self.section_tlsh) < 0:
            raise DataError("TLSH distance thresholds must be nonnegative.")
        if not 1 <= self.ssdeep <= 100 or self.min_section_bytes < 1:
            raise DataError("Require ssdeep in [1, 100] and a positive section length.")


@dataclass(frozen=True)
class Section:
    index: int
    offset: int
    size: int
    flags: int
    sha256: str
    tlsh: str | None
    ssdeep: str


@dataclass(frozen=True)
class Executable:
    source_sha256: str
    exe_sha256: str
    size: int
    tlsh: str | None
    sections: tuple[Section, ...]
    lief_version: str
    stream_ssdeep: str | None = None


def fingerprint(
    payload: bytes, audit: dict[str, Any], tools, *, hash_stream_ssdeep=False
) -> Executable:
    """Use the verified EXE stream and its recorded LIEF ranges without reparsing RAW."""
    exe_sha256 = sha256(payload).hexdigest()
    if (
        audit["status"] != "success"
        or not payload
        or audit["representation_sha256"] != exe_sha256
        or audit["extracted_bytes"] != len(payload)
    ):
        raise DataError("EXE bytes differ from successful LIEF evidence.")

    sections = []
    cursor = 0
    seen_indices = set()
    for row in audit["sections"]:
        size = row["copied_bytes"]
        if size == 0:
            continue
        start, end = row["effective_start"], row["effective_end"]
        index = row["index"]
        if (
            not row["selected"]
            or index in seen_indices
            or start < 0
            or end > audit["input_bytes"]
            or end - start != size
            or size < 0
            or row["output_offset"] != cursor
            or cursor + size > len(payload)
        ):
            raise DataError("Invalid or overlapping LIEF executable ranges.")
        data = payload[cursor : cursor + size]
        sections.append(
            Section(
                index,
                start,
                size,
                row["characteristics"],
                sha256(data).hexdigest(),
                tools.tlsh_hash(data),
                tools.ssdeep_hash(data),
            )
        )
        cursor += size
        seen_indices.add(index)
    if cursor != len(payload):
        raise DataError("LIEF executable ranges do not cover the EXE stream.")
    by_offset = sorted(sections, key=lambda section: section.offset)
    if any(x.offset + x.size > y.offset for x, y in pairwise(by_offset)):
        raise DataError("Overlapping LIEF executable ranges.")
    return Executable(
        audit["input_sha256"],
        exe_sha256,
        cursor,
        tools.tlsh_hash(payload),
        tuple(sections),
        audit["lief_version"],
        tools.ssdeep_hash(payload) if hash_stream_ssdeep else None,
    )


def _ssdeep_score(left: str, right: str, tools):
    left_size, *left_parts = left.split(":")
    right_size, *right_parts = right.split(":")
    a, b = int(left_size), int(right_size)
    if a == b:
        parts = zip(left_parts, right_parts, strict=True)
    elif a == 2 * b:
        parts = [(left_parts[0], right_parts[1])]
    elif b == 2 * a:
        parts = [(left_parts[1], right_parts[0])]
    else:
        return None, "incompatible_block_sizes"
    if not any(min(len(x), len(y)) >= 7 for x, y in parts):
        return None, "uninformative_digest"
    return tools.ssdeep_compare(left, right), None


def eligible_sections(item: Executable, rule: Thresholds) -> tuple[Section, ...]:
    return tuple(
        sorted(
            (section for section in item.sections if section.size >= rule.min_section_bytes),
            key=lambda section: section.index,
        )
    )


def candidate_distances(left, right, a, b, tools):
    exe_diff = tools.tlsh_diff(left.tlsh, right.tlsh) if left.tlsh and right.tlsh else None
    section_diff = min(
        (tools.tlsh_diff(x.tlsh, y.tlsh) for x in a for y in b if x.tlsh and y.tlsh),
        default=None,
    )
    return exe_diff, section_diff


def compare(
    left: Executable, right: Executable, rule: Thresholds, tools, *, distances=None
) -> dict:
    """Return both candidate signals and independent exact/fuzzy edge evidence."""
    left, right = sorted((left, right), key=lambda item: item.source_sha256)
    a, b = eligible_sections(left, rule), eligible_sections(right, rule)
    exe_diff, section_diff = (
        candidate_distances(left, right, a, b, tools) if distances is None else distances
    )
    exe_hit = exe_diff is not None and exe_diff <= rule.exe_tlsh
    section_hit = section_diff is not None and section_diff <= rule.section_tlsh
    exact = left.exe_sha256 == right.exe_sha256
    result = {
        "left": left.source_sha256,
        "right": right.source_sha256,
        "exact": exact,
        "exe_tlsh_distance": exe_diff,
        "section_tlsh_distance": section_diff,
        "exe_candidate": exe_hit,
        "section_candidate": section_hit,
        "left_bytes": left.size,
        "right_bytes": right.size,
        "fuzzy": "outside_candidate_gate",
        "matched_bytes": None,
        "left_coverage": None,
        "right_coverage": None,
        "matches": [],
        "section_comparisons": [],
    }
    if not (exe_hit or section_hit):
        return result

    from scipy.optimize import linear_sum_assignment

    weights = [[0] * len(b) for _ in a]
    possible_weights = [[0] * len(b) for _ in a]
    eligible = {}
    comparisons = []
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            same = x.sha256 == y.sha256
            score, reason = (None, None) if same else _ssdeep_score(x.ssdeep, y.ssdeep, tools)
            weight = min(x.size, y.size)
            evidence = {
                "left_section": x.index,
                "right_section": y.index,
                "exact": same,
                "ssdeep_score": score,
                "unavailable_reason": reason,
            }
            comparisons.append(evidence)
            if same or (score is not None and score >= rule.ssdeep):
                weights[i][j] = weight
                eligible[i, j] = {**evidence, "matched_bytes": weight}
            possible_weights[i][j] = weight if reason else weights[i][j]

    def covers(weight):
        return 5 * weight >= 4 * max(left.size, right.size)

    # Canonical source and section order fixes the input order for solver ties.
    assignment = (
        zip(*linear_sum_assignment(weights, maximize=True), strict=True) if a and b else ()
    )
    matches = [eligible[i, j] for i, j in assignment if (i, j) in eligible]
    matched = sum(match["matched_bytes"] for match in matches)
    status = "accepted" if covers(matched) else "not_confirmed"
    if status == "not_confirmed" and possible_weights != weights:
        row, column = linear_sum_assignment(possible_weights, maximize=True)
        if covers(sum(possible_weights[i][j] for i, j in zip(row, column, strict=True))):
            status = "insufficient_evidence"
    result.update(
        fuzzy=status,
        matched_bytes=matched,
        left_coverage=matched / left.size,
        right_coverage=matched / right.size,
        matches=matches,
        section_comparisons=comparisons,
    )
    return result
