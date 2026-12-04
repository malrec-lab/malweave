"""Run an exact all-pairs E1.2 pilot from a frozen source list and EXE job evidence."""

from argparse import ArgumentParser
from collections import Counter
from contextlib import closing
import gzip
from hashlib import sha256
from importlib.metadata import version
from itertools import combinations
import json
from math import comb
from pathlib import Path
import re
import sqlite3
from time import perf_counter

from malweave.data.near_copy import Thresholds, compare, fingerprint
from malweave.data.near_copy_hashes import SimilarityHashes
from malweave.data.s3_layout import EXE_PREFIX, sharded_key
from malweave.data.storage_io import DataError, digest, job_lock, json_write


def load_executables(sources, jobs, exe_root, tools):
    fingerprints = {}
    errors = {}
    seen = set()
    for path in jobs:
        uri = path.resolve(strict=True).as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            rows = db.execute("SELECT sha256,status,exe_sha256,exe_bytes,audit FROM source")
            for source, status, exe_sha256, size, evidence in rows:
                if source not in sources:
                    continue
                if source in seen:
                    raise DataError(
                        f"Selected source occurs in multiple EXE checkpoints: {source}"
                    )
                seen.add(source)
                if status != "success":
                    errors[source] = f"EXE outcome: {status}"
                    continue
                try:
                    if not re.fullmatch(r"[a-f0-9]{64}", exe_sha256 or ""):
                        raise DataError("Invalid EXE identity in checkpoint.")
                    audit = json.loads(gzip.decompress(evidence))
                    if (
                        audit["input_sha256"],
                        audit["representation_sha256"],
                        audit["extracted_bytes"],
                    ) != (
                        source,
                        exe_sha256,
                        size,
                    ):
                        raise DataError("LIEF evidence disagrees with checkpoint identity.")
                    payload = (exe_root / sharded_key(EXE_PREFIX, exe_sha256)).read_bytes()
                    fingerprints[source] = fingerprint(payload, audit, tools)
                except (EOFError, OSError, ValueError, KeyError, TypeError) as error:
                    errors[source] = str(error)
    errors.update(dict.fromkeys(sources - seen, "Missing EXE checkpoint row"))
    return fingerprints, errors


def audit_pairs(fingerprints, rule, tools):
    import networkx as nx

    started = perf_counter()
    graph = nx.Graph()
    graph.add_nodes_from(sorted(fingerprints))
    pairs = []
    counts = Counter()
    for left, right in combinations(sorted(fingerprints), 2):
        pair = compare(fingerprints[left], fingerprints[right], rule, tools)
        pairs.append(pair)
        exe, section = pair["exe_candidate"], pair["section_candidate"]
        counts["exe_candidates"] += exe
        counts["section_candidates"] += section
        counts["intersection"] += exe and section
        counts["union"] += exe or section
        counts["exact"] += pair["exact"]
        counts[pair["fuzzy"]] += 1
        if pair["exact"] or pair["fuzzy"] == "accepted":
            graph.add_edge(left, right)

    groups = {}
    for component in nx.connected_components(graph):
        members = sorted(component)
        groups[members[0]] = members
    return {
        "counts": dict(counts),
        "pair_audit_seconds": round(perf_counter() - started, 6),
        "groups": groups,
        "bridges": sorted(sorted(edge) for edge in nx.bridges(graph)),
        "pairs": pairs,
    }


def checkpoint_digest(path: Path) -> str:
    wal = path.with_name(path.name + "-wal")
    if wal.exists() and wal.stat().st_size:
        raise DataError(f"Use a completed SQLite snapshot with no pending WAL: {path}")
    return digest(path)


def main():
    from dataclasses import asdict

    parser = ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sources", type=Path, required=True, help="One eligible SHA-256 per line."
    )
    parser.add_argument("--exe-state", type=Path, action="append", required=True)
    parser.add_argument(
        "--exe-root", type=Path, required=True, help="Parent of representations/exe."
    )
    parser.add_argument("--libfuzzy", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-pairs", type=int, default=10_000)
    parser.add_argument("--exe-tlsh", type=int, required=True)
    parser.add_argument("--section-tlsh", type=int, required=True)
    parser.add_argument("--ssdeep", type=int, required=True)
    parser.add_argument("--min-section-bytes", type=int, required=True)
    args = parser.parse_args()
    try:
        rule = Thresholds(args.exe_tlsh, args.section_tlsh, args.ssdeep, args.min_section_bytes)
        content = args.sources.read_bytes()
        ids = content.decode("ascii").splitlines()
        sources = set(ids)
        if (
            len(ids) < 2
            or len(sources) != len(ids)
            or any(not re.fullmatch(r"[a-f0-9]{64}", source) for source in sources)
        ):
            raise DataError("Supply at least two unique lowercase SHA-256 identities.")
        if comb(len(sources), 2) > args.max_pairs:
            raise DataError("Exact scan exceeds --max-pairs; use a small, predefined audit pool.")
        with job_lock(args.output_dir):
            output = args.output_dir / "e12-pilot.json"
            if output.exists():
                raise DataError("Use a new output directory for each pilot configuration.")
            tools = SimilarityHashes(args.libfuzzy)
            checkpoints = [
                {"path": str(path), "sha256": checkpoint_digest(path)} for path in args.exe_state
            ]
            fingerprints, errors = load_executables(sources, args.exe_state, args.exe_root, tools)
            if any(
                checkpoint_digest(path) != saved["sha256"]
                for path, saved in zip(args.exe_state, checkpoints, strict=True)
            ):
                raise DataError("EXE checkpoints changed during the pilot.")
            report = {
                "thresholds": asdict(rule),
                "coverage_required": 0.8,
                "sources_sha256": sha256(content).hexdigest(),
                "checkpoints": checkpoints,
                "tools": {
                    **tools.identity,
                    "scipy": version("scipy"),
                    "networkx": version("networkx"),
                },
                "source_errors": errors,
                "fingerprints": {source: asdict(item) for source, item in fingerprints.items()},
                **audit_pairs(fingerprints, rule, tools),
            }
            json_write(output, report)
            print(f"{len(report['pairs'])} pairs, {len(errors)} source errors: {output}")
            return int(bool(errors))
    except (OSError, ValueError, ImportError, sqlite3.Error) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
