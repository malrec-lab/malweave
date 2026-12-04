"""Run a resumable, size-bounded E1.2 scan over frozen LIEF evidence."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
import gzip
from importlib.metadata import version
import json
from math import comb
import os
from pathlib import Path
import sqlite3
from time import monotonic

from malweave.data.dataset_storage import _client, _destination
from malweave.data.near_copy import (
    Executable,
    Section,
    Thresholds,
    candidate_distances,
    compare,
    eligible_sections,
    fingerprint,
)
from malweave.data.near_copy_hashes import SimilarityHashes
from malweave.data.s3_layout import EXE_PREFIX, sharded_key
from malweave.data.storage_io import DataError, digest, job_lock, json_write


def load_fingerprint(value):
    row = json.loads(value)
    row["sections"] = tuple(Section(**section) for section in row["sections"])
    return Executable(**row)


def fingerprint_batch(client, targets, rows, tools, workers, *, stream_ssdeep_or=False):
    from botocore.exceptions import BotoCoreError, ClientError

    def process(row):
        source, dataset, exe_sha256, size, evidence = row
        try:
            key = sharded_key(EXE_PREFIX, exe_sha256)
            response = client.get_object(**targets[dataset], Key=key)
            with closing(response["Body"]) as stream:
                payload = stream.read(size + 1)
            audit = json.loads(gzip.decompress(evidence))
            result = fingerprint(payload, audit, tools, hash_stream_ssdeep=stream_ssdeep_or)
            if (result.source_sha256, result.exe_sha256, result.size) != (
                source,
                exe_sha256,
                size,
            ):
                raise DataError("Fingerprint identity differs from pinned manifest.")
            return source, json.dumps(asdict(result)), None
        except (
            BotoCoreError,
            ClientError,
            EOFError,
            OSError,
            ValueError,
            KeyError,
            TypeError,
        ) as error:
            code = getattr(error, "response", {}).get("Error", {}).get("Code")
            return source, None, code or type(error).__name__

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(process, rows))


def representatives(fingerprints):
    exact = defaultdict(list)
    views = {}
    for item in fingerprints:
        exact[item.exe_sha256].append(item.source_sha256)
        # Same bytes and ordered lengths imply the same section digests. Section
        # index and file offset affect evidence, but cannot change match coverage.
        key = item.exe_sha256, tuple(section.size for section in item.sections)
        views.setdefault(key, item)
    return exact, sorted(views.values(), key=lambda item: (item.size, item.source_sha256))


def scan_row(views, sections, index, rule, tools, *, stream_ssdeep_or=False):
    left = views[index]
    counts = Counter()
    accepted = []
    for right_index in range(index + 1, len(views)):
        right = views[right_index]
        if 5 * left.size < 4 * right.size:
            break
        if left.exe_sha256 == right.exe_sha256:
            counts["exact_view_pair"] += 1
            continue
        counts["compared"] += 1
        distances = candidate_distances(left, right, sections[index], sections[right_index], tools)
        exe_distance, section_distance = distances
        exe = exe_distance is not None and exe_distance <= rule.exe_tlsh
        section = section_distance is not None and section_distance <= rule.section_tlsh
        counts["stream"] += exe
        counts["section"] += section
        counts["both"] += exe and section
        if stream_ssdeep_or:
            score = tools.ssdeep_compare(left.stream_ssdeep, right.stream_ssdeep)
            ssdeep = score >= rule.ssdeep
            counts["stream_ssdeep"] += ssdeep
            counts["tlsh_only"] += (exe or section) and not ssdeep
            counts["ssdeep_only"] += ssdeep and not (exe or section)
            counts["both_tools"] += (exe or section) and ssdeep
            if exe or section or ssdeep:
                counts["accepted"] += 1
                accepted.append(
                    {
                        "left": left.source_sha256,
                        "right": right.source_sha256,
                        "left_bytes": left.size,
                        "right_bytes": right.size,
                        "exe_tlsh_distance": exe_distance,
                        "section_tlsh_distance": section_distance,
                        "stream_ssdeep_score": score,
                        "stream_tlsh_hit": exe,
                        "section_tlsh_hit": section,
                        "stream_ssdeep_hit": ssdeep,
                    }
                )
            else:
                counts["outside_candidate_gate"] += 1
            continue
        if not (exe or section):
            counts["outside_candidate_gate"] += 1
            continue
        pair = compare(left, right, rule, tools, distances=distances)
        counts[pair["fuzzy"]] += 1
        if pair["fuzzy"] == "accepted":
            accepted.append(pair)
    return counts, accepted


def export_result(state, exact, coverage, output):
    import networkx as nx

    graph = nx.Graph()
    graph.add_nodes_from(exact)
    exe_by_source = {source: exe for exe, sources in exact.items() for source in sources}
    counts = Counter()
    for (value,) in state.execute("SELECT counts FROM scanned"):
        counts.update(json.loads(value))
    for left, right in state.execute("SELECT left_id, right_id FROM edge"):
        graph.add_edge(exe_by_source[left], exe_by_source[right])
    groups = {}
    for component in nx.connected_components(graph):
        sources = sorted(source for exe in component for source in exact[exe])
        groups[sources[0]] = sources
    json_write(output / "groups.private.json", groups)
    bridges = sorted(sorted(edge) for edge in nx.bridges(graph))
    json_write(output / "bridges.private.json", bridges)
    json_write(
        output / "summary.json",
        {
            **coverage,
            "scan_counts": dict(counts),
            "size_pruned_view_pairs": comb(coverage["distinct_views"], 2)
            - counts["compared"]
            - counts["exact_view_pair"],
            "exact_groups": len(exact),
            "exact_source_pairs": sum(comb(len(sources), 2) for sources in exact.values()),
            "groups": len(groups),
            "inter_exe_bridges": len(bridges),
            "largest_group": max(map(len, groups.values())),
            "status": "provisional",
        },
    )


def run(plan_path, output, tools, rule, workers, session_seconds, *, stream_ssdeep_or=False):
    started = monotonic()
    deadline = started + session_seconds
    implementation = {
        name: digest(Path(__file__).with_name(name))
        for name in ("near_copy.py", "near_copy_hashes.py", "near_copy_scan.py")
    }
    identity = json.dumps(
        [
            digest(plan_path),
            tools.identity,
            asdict(rule),
            implementation,
            version("scipy"),
            stream_ssdeep_or,
        ],
        sort_keys=True,
    )
    with (
        job_lock(output),
        closing(sqlite3.connect(plan_path.resolve().as_uri() + "?mode=ro", uri=True)) as plan,
        closing(sqlite3.connect(output / "state.sqlite3")) as state,
    ):
        state.executescript("""
            CREATE TABLE IF NOT EXISTS run (id INTEGER PRIMARY KEY CHECK (id = 1), identity TEXT);
            CREATE TABLE IF NOT EXISTS fingerprint (source TEXT PRIMARY KEY, value TEXT, error TEXT);
            CREATE TABLE IF NOT EXISTS scanned (row_id INTEGER PRIMARY KEY, counts TEXT);
            CREATE TABLE IF NOT EXISTS edge (
                left_id TEXT, right_id TEXT, evidence TEXT, PRIMARY KEY(left_id, right_id));
        """)
        with state:
            state.execute("INSERT OR IGNORE INTO run VALUES (1, ?)", (identity,))
            if state.execute("SELECT identity FROM run").fetchone()[0] != identity:
                raise DataError("Saved scan uses different inputs, tools or thresholds.")
        completed = {
            r[0] for r in state.execute("SELECT source FROM fingerprint WHERE error IS NULL")
        }
        client = _client(None, max_pool_connections=workers)
        targets = {
            ds: _destination(ds) for (ds,) in plan.execute("SELECT DISTINCT dataset FROM source")
        }
        rows = plan.execute(
            "SELECT source, dataset, exe_sha256, size, audit FROM source ORDER BY source"
        )
        while batch := rows.fetchmany(128):
            if monotonic() >= deadline:
                return
            pending = [row for row in batch if row[0] not in completed]
            if pending:
                results = fingerprint_batch(
                    client, targets, pending, tools, workers, stream_ssdeep_or=stream_ssdeep_or
                )
                with state:
                    state.executemany(
                        "INSERT OR REPLACE INTO fingerprint VALUES (?, ?, ?)", results
                    )
                completed.update(source for source, _, error in results if error is None)
                if len(completed) % 1024 < len(results):
                    print(f"Fingerprints ready: {len(completed)}", flush=True)
        errors = dict(
            state.execute("SELECT source,error FROM fingerprint WHERE error IS NOT NULL")
        )
        if errors:
            json_write(output / "fingerprint-errors.private.json", errors)
            print(f"Fingerprint failures: {len(errors)}. Resume to retry.", flush=True)
            return
        (output / "fingerprint-errors.private.json").unlink(missing_ok=True)
        fingerprints = [
            load_fingerprint(value)
            for (value,) in state.execute("SELECT value FROM fingerprint ORDER BY source")
        ]
        exact, views = representatives(fingerprints)
        coverage = {
            "files": len(fingerprints),
            "streams_with_tlsh": sum(item.tlsh is not None for item in fingerprints),
            "streams_with_ssdeep": sum(item.stream_ssdeep is not None for item in fingerprints),
            "edge_policy": "tlsh_or_stream_ssdeep" if stream_ssdeep_or else "section_confirmation",
            "thresholds": asdict(rule),
            "sections": sum(len(item.sections) for item in fingerprints),
            "sections_with_tlsh": sum(
                section.tlsh is not None for item in fingerprints for section in item.sections
            ),
            "distinct_views": len(views),
            "fingerprinting_session_seconds": monotonic() - started,
        }
        json_write(output / "coverage.json", coverage)
        start = state.execute("SELECT COALESCE(MAX(row_id) + 1, 0) FROM scanned").fetchone()[0]
        sections = [eligible_sections(item, rule) for item in views]
        for index in range(start, len(views)):
            if monotonic() >= deadline:
                print(f"Paused after {index}/{len(views)} scan rows.", flush=True)
                return
            row_started = monotonic()
            counts, edges = scan_row(
                views, sections, index, rule, tools, stream_ssdeep_or=stream_ssdeep_or
            )
            counts["scan_microseconds"] = round((monotonic() - row_started) * 1_000_000)
            with state:
                state.executemany(
                    "INSERT INTO edge VALUES (?, ?, ?)",
                    ((edge["left"], edge["right"], json.dumps(edge)) for edge in edges),
                )
                state.execute("INSERT INTO scanned VALUES (?, ?)", (index, json.dumps(counts)))
            if (index + 1) % 256 == 0:
                print(f"Scanned {index + 1}/{len(views)} rows", flush=True)
        export_result(state, exact, {**coverage, "session_seconds": monotonic() - started}, output)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--libfuzzy", type=Path, required=True)
    parser.add_argument("--exe-tlsh", type=int, required=True)
    parser.add_argument("--section-tlsh", type=int, required=True)
    parser.add_argument("--ssdeep", type=int, required=True)
    parser.add_argument("--min-section-bytes", type=int, required=True)
    parser.add_argument("--stream-ssdeep-or", action="store_true")
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--session-seconds", type=int, default=10 * 3600)
    args = parser.parse_args()
    if min(args.workers, args.session_seconds) < 1:
        parser.error("workers and session-seconds must be positive")
    os.umask(0o077)
    run(
        args.plan,
        args.output,
        SimilarityHashes(args.libfuzzy),
        Thresholds(args.exe_tlsh, args.section_tlsh, args.ssdeep, args.min_section_bytes),
        args.workers,
        args.session_seconds,
        stream_ssdeep_or=args.stream_ssdeep_or,
    )


if __name__ == "__main__":
    main()
