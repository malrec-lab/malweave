"""Prepare a private E1.2 plan from a frozen cohort and completed EXE checkpoints."""

from argparse import ArgumentParser
from contextlib import closing
import csv
import gzip
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from malweave.data.near_copy_pilot import checkpoint_digest
from malweave.data.storage_io import DataError, digest, durable_replace


def prepare(freeze_path, releases, jobs, output):
    freeze = json.loads(freeze_path.read_text())
    cohort_path = freeze_path.with_name("candidate-pool.private.json")
    cohort_digest = digest(cohort_path)
    if cohort_digest != freeze["artifacts_sha256"][cohort_path.name]:
        raise DataError("Cohort checksum differs from freeze record.")
    pins_path = freeze_path.with_name("input-pins.json")
    if digest(pins_path) != freeze["artifacts_sha256"][pins_path.name]:
        raise DataError("Release pins differ from freeze record.")
    pins = json.loads(pins_path.read_text())["releases"]
    cohort = json.loads(cohort_path.read_text())
    selected = {row["source_sha256"]: row for row in cohort}
    if not selected or len(selected) != len(cohort):
        raise DataError("Expected nonempty cohort with unique source identities.")
    expected = {}
    for dataset in sorted({row["dataset"] for row in cohort}):
        manifest = releases / dataset / "representations/exe/manifest.csv"
        if digest(manifest) != pins[dataset]["digests"]["representations/exe/manifest.csv"]:
            raise DataError(f"EXE manifest checksum differs from freeze record: {dataset}")
        with manifest.open(newline="") as stream:
            for row in csv.DictReader(stream):
                source = row["source_sha256"]
                frozen = selected.get(source)
                if frozen is None or frozen["dataset"] != dataset:
                    continue
                if source in expected or (row["status"], row["exe_sha256"]) != (
                    "success",
                    frozen["exe_sha256"],
                ):
                    raise DataError(f"Release row disagrees with frozen cohort: {source}")
                expected[source] = (dataset, row["exe_sha256"], int(row["exe_bytes"]))
    if expected.keys() != selected.keys():
        raise DataError(
            f"Release rows missing for {len(selected.keys() - expected.keys())} files."
        )

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / "plan.sqlite3"
        with closing(sqlite3.connect(staged)) as plan, plan:
            plan.execute("CREATE TABLE metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
            plan.execute("INSERT INTO metadata VALUES (?, ?)", ("cohort_sha256", cohort_digest))
            plan.execute("""CREATE TABLE source (source TEXT PRIMARY KEY, dataset TEXT NOT NULL,
                         exe_sha256 TEXT NOT NULL, size INTEGER NOT NULL, audit BLOB NOT NULL)""")
            for path in sorted(jobs.glob("*-exe-full*/state.sqlite3")):
                pin = checkpoint_digest(path)
                with closing(
                    sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
                ) as db:
                    rows = db.execute(
                        "SELECT sha256,status,exe_sha256,exe_bytes,audit FROM source"
                    )
                    for source, status, exe_sha256, size, audit in rows:
                        entry = expected.get(source)
                        if entry is None or not path.parent.name.startswith(
                            entry[0] + "-exe-full"
                        ):
                            continue
                        if (status, exe_sha256, size) != ("success", *entry[1:]) or not audit:
                            raise DataError(f"Checkpoint disagrees with frozen cohort: {source}")
                        evidence = json.loads(gzip.decompress(audit))
                        fields = (
                            "status",
                            "input_sha256",
                            "representation_sha256",
                            "extracted_bytes",
                            "input_bytes",
                            "lief_version",
                            "sections",
                        )
                        audit = gzip.compress(
                            json.dumps({name: evidence[name] for name in fields}).encode(), mtime=0
                        )
                        plan.execute(
                            "INSERT INTO source VALUES (?, ?, ?, ?, ?)", (source, *entry, audit)
                        )
                if checkpoint_digest(path) != pin:
                    raise DataError(f"Checkpoint changed while reading: {path}")
                plan.execute("INSERT INTO metadata VALUES (?, ?)", (path.parent.name, pin))
            missing = len(expected) - plan.execute("SELECT COUNT(*) FROM source").fetchone()[0]
            if missing:
                raise DataError(f"EXE checkpoint evidence missing for {missing} files.")
        with staged.open("rb") as stream:
            os.fsync(stream.fileno())
        durable_replace(staged, output)
    print(f"Prepared {len(cohort)} pinned files; plan SHA-256: {digest(output)}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--freeze", type=Path, required=True)
    parser.add_argument("--releases", type=Path, required=True)
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    prepare(args.freeze, args.releases, args.jobs, args.output)
