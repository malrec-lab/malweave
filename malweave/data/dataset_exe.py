"""Prepare the same EXE representation from each published RAW dataset."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic

import lief

from malweave.data.dataset_inventory import load_sources_csv
from malweave.data.dataset_storage import (
    _JOB_ID,
    RAW_PHASE,
    _client,
    _destination,
    _put_state,
    _s3_errors,
    fetch_dataset,
    put_release_artifact,
    register_raw_artifacts,
)
from malweave.data.exe_extraction import (
    RawSource,
    initialize_exe_state,
    read_extraction_counts,
    run_extraction_batch,
)
from malweave.data.s3_layout import DATASET_RECEIPT, EXE_MANIFEST, INVENTORY
from malweave.data.storage_io import DataError, atomic_bytes, digest, job_lock, json_write
from malweave.training.contracts import _private_path

MANIFEST_FIELDS = (
    "source_sha256",
    "source_key",
    "source_bytes",
    "status",
    "exe_sha256",
    "exe_key",
    "exe_bytes",
    "error",
)
SCRATCH_RESERVE = 5 * 1024**3


def _extractor_identity() -> str:
    files = ("dataset_exe.py", "exe_extraction.py", "pe_worker.py", "pe_sections.py")
    versions = [lief.__version__, *(digest(Path(__file__).with_name(name)) for name in files)]
    return sha256("\n".join(versions).encode()).hexdigest()


def _publish_completed(client, target, dataset, job, db, inventory_hash):
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(MANIFEST_FIELDS)
    writer.writerows(
        db.execute(
            "SELECT sha256,source_key,size,status,exe_sha256,exe_key,exe_bytes,error "
            "FROM source ORDER BY sha256"
        )
    )
    content = output.getvalue().encode()
    atomic_bytes(job / "manifest.csv", content)
    with TemporaryDirectory(prefix=".publish-", dir=job) as directory:
        path = Path(directory) / "state.sqlite3"
        with closing(sqlite3.connect(path)) as backup:
            db.backup(backup)
            backup.execute("PRAGMA journal_mode=DELETE")
            if backup.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise DataError("The EXE snapshot failed SQLite integrity checking.")
        _put_state(client, target, f"audit/jobs/{job.name}/state.sqlite3", path)
    checksum = put_release_artifact(client, target, EXE_MANIFEST, content, content_type="text/csv")
    register_raw_artifacts(client, target, dataset, inventory_hash, {EXE_MANIFEST: checksum})
    return checksum


def run_dataset_exe(
    dataset: str,
    job: Path,
    *,
    profile: str | None = None,
    workers: int = 16,
    limit: int | None = None,
    resume: bool = False,
) -> dict:
    """Extract, record and publish EXE using the current inventory for one dataset."""
    if not 1 <= workers <= 64 or (limit is not None and limit < 1):
        raise DataError("Workers must be between 1 and 64 and limits must be positive.")
    _private_path(job, "EXE extraction job")
    job = job.expanduser().resolve()
    if not _JOB_ID.fullmatch(job.name):
        raise DataError("Job IDs use lowercase letters, digits and internal hyphens.")
    target = _destination(dataset)
    with job_lock(job), _s3_errors():
        state = job / "state.sqlite3"
        if state.is_symlink() or state.is_file() != resume:
            raise DataError("Use a fresh job directory, or pass --resume with its existing state.")
        inventory = fetch_dataset(dataset, profile=profile)["inventory"]
        receipt = json.loads((inventory.parent / DATASET_RECEIPT).read_bytes())
        if receipt["phase"] != RAW_PHASE:
            raise DataError("Use the existing EXE manifest for a complete dataset release.")
        rows, _ = load_sources_csv(dataset, inventory)
        if len(rows) != receipt["raw_sources"]:
            raise DataError("The inventory count differs from its RAW receipt.")
        sources = {
            row["sha256"]: RawSource(row["sha256"], row["key"], row["size"], etag=row["etag"])
            for row in rows
        }
        client = _client(profile, max_pool_connections=workers)
        identity = receipt["digests"][INVENTORY]
        destination = f"{target['ExpectedBucketOwner']}:{target['Bucket']}:representations"
        extractor = _extractor_identity()
        state.touch(mode=0o600, exist_ok=True)
        settings = {"input_sha256": identity, "destination": destination, "extractor": extractor}
        with closing(sqlite3.connect(state)) as db, ThreadPoolExecutor(workers) as executor:
            if not resume:
                initialize_exe_state(db, list(sources.values()), settings)
            else:
                try:
                    saved_settings = dict(db.execute("SELECT key,value FROM settings"))
                except sqlite3.Error as error:
                    raise DataError("Invalid SQLite state for a shared EXE job.") from error
                if saved_settings != settings:
                    raise DataError(
                        "The EXE job was created for a different inventory or extractor."
                    )
                existing = {
                    sha: (key, size)
                    for sha, key, size in db.execute("SELECT sha256,source_key,size FROM source")
                }
                if existing != {sha: (item.s3_key, item.size) for sha, item in sources.items()}:
                    raise DataError("The saved EXE job does not cover the current inventory.")

            attempts = 0
            started = monotonic()
            statuses = read_extraction_counts(db)
            while limit is None or attempts < limit:
                count = workers if limit is None else min(workers, limit - attempts)
                next_status = "error" if statuses["error"] else "pending"
                selected = db.execute(
                    "SELECT sha256 FROM source WHERE status=? ORDER BY sha256 LIMIT ?",
                    (next_status, count),
                ).fetchall()
                if not selected:
                    break
                batch = [sources[row[0]] for row in selected]
                if shutil.disk_usage(job).free < SCRATCH_RESERVE + 3 * sum(s.size for s in batch):
                    raise DataError(
                        "Insufficient scratch space for the active EXE batch and reserve."
                    )
                failures = run_extraction_batch(
                    client,
                    target["Bucket"],
                    target["ExpectedBucketOwner"],
                    batch,
                    db,
                    job,
                    workers=workers,
                    run_started=started,
                    status_counts=statuses,
                    executor=executor,
                )
                attempts += len(batch)
                if failures:
                    raise DataError(f"{failures} sources failed. Resolve the errors and resume.")

            result = {
                "dataset": dataset,
                "inventory_sha256": identity,
                "sources": len(sources),
                "statuses": {status: count for status, count in statuses.items() if count},
                "pending": statuses["pending"],
                "unique_exe": db.execute(
                    "SELECT COUNT(DISTINCT exe_sha256) FROM source WHERE status='success'"
                ).fetchone()[0],
                "exe_bytes_before_dedup": db.execute(
                    "SELECT COALESCE(SUM(exe_bytes),0) FROM source WHERE status='success'"
                ).fetchone()[0],
            }
            if not statuses["pending"] and not statuses["error"]:
                result["manifest_sha256"] = _publish_completed(
                    client, target, dataset, job, db, identity
                )
            json_write(job / "summary.json", result)
        return result
