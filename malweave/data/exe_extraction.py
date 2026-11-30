"""Download pinned RAW objects and extract EXE with the shared LIEF worker."""

from base64 import b64encode
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import closing
from dataclasses import dataclass
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from time import monotonic, sleep
from typing import Any

from malweave.data.s3_layout import EXE_PREFIX, sharded_key
from malweave.data.storage_io import DataError, digest, durable_replace

DEFAULT_LIEF_MEMORY_MIB = 1024


@dataclass(frozen=True)
class RawSource:
    """The S3 key and immutable identity of one source object."""

    sha256: str
    s3_key: str
    size: int
    detected_format: str = "pe"
    etag: str | None = None


def put_exe_artifact(
    client: Any,
    bucket: str,
    owner: str,
    key: str,
    payload: bytes,
    *,
    content_type: str = "application/octet-stream",
) -> None:
    """Write a content-addressed representation only once and verify its metadata."""
    import hashlib

    from botocore.exceptions import ClientError

    digest = sha256(payload).hexdigest()
    for attempt in range(3):
        try:
            client.put_object(
                Bucket=bucket,
                Key=key,
                Body=payload,
                ContentMD5=b64encode(hashlib.md5(payload).digest()).decode(),
                ContentType=content_type,
                Metadata={"sha256": digest},
                ServerSideEncryption="AES256",
                IfNoneMatch="*",
                ExpectedBucketOwner=owner,
            )
            break
        except ClientError as error:
            code = error.response["Error"]["Code"]
            if code in {"PreconditionFailed", "412"}:
                break
            if code not in {"ConditionalRequestConflict", "409"} or attempt == 2:
                raise
            sleep(0.2 * (attempt + 1))
    head = client.head_object(Bucket=bucket, Key=key, ExpectedBucketOwner=owner)
    if head["ContentLength"] != len(payload) or head.get("Metadata", {}).get("sha256") != digest:
        raise DataError("Existing EXE object does not match its content address.")


def download_verified_raw(
    client: Any, bucket: str, owner: str, source: RawSource, destination: Path
) -> None:
    """Stream RAW to disk using the inventory ETag and verify its complete SHA-256."""
    if destination.exists():
        if destination.stat().st_size == source.size and digest(destination) == source.sha256:
            return
        destination.unlink()

    target = {"Bucket": bucket, "ExpectedBucketOwner": owner, "Key": source.s3_key}
    etag = source.etag
    if etag is None:
        head = client.head_object(**target)
        if head["ContentLength"] != source.size:
            raise DataError("RAW size differs from the source inventory.")
        etag = head["ETag"]

    temporary = destination.with_suffix(".part")
    try:
        response = client.get_object(**target, IfMatch=etag)
        with closing(response["Body"]) as body, temporary.open("wb") as out:
            os.fchmod(out.fileno(), 0o600)
            if response.get("ContentLength", source.size) != source.size or (
                source.etag is not None and response.get("ETag") != etag
            ):
                raise DataError("RAW size or ETag differs from the pinned inventory.")
            checksum = sha256()
            size = 0
            while block := body.read(1024**2):
                size += len(block)
                if size > source.size:
                    raise DataError("S3 returned more RAW bytes than the inventory records.")
                checksum.update(block)
                out.write(block)
            if size != source.size or checksum.hexdigest() != source.sha256:
                raise DataError("Downloaded RAW differs from its recorded size or SHA-256.")
            out.flush()
            os.fsync(out.fileno())
        durable_replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def extract_source_exe(
    client: Any,
    bucket: str,
    owner: str,
    source: RawSource,
    scratch: Path,
    *,
    lief_memory_mib: int = DEFAULT_LIEF_MEMORY_MIB,
) -> dict[str, Any]:
    """Download and parse one source in an isolated subprocess without executing it."""
    started = monotonic()
    root = scratch / "staging" / source.sha256
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    source_path, output_path, report_path = root / "raw", root / "exe", root / "report.json"
    download_verified_raw(client, bucket, owner, source, source_path)
    output_path.unlink(missing_ok=True)
    report_path.unlink(missing_ok=True)
    command = [
        sys.executable,
        "-m",
        "malweave.data.pe_worker",
        "--input",
        str(source_path),
        "--output",
        str(output_path),
        "--report",
        str(report_path),
        "--memory-limit",
        str(lief_memory_mib * 1024**2),
    ]
    result = subprocess.run(command, capture_output=True, timeout=120, check=False)
    if result.returncode or not report_path.is_file():
        raise DataError(f"LIEF worker failed with exit code {result.returncode}.")
    audit = json.loads(report_path.read_text())
    audit.update(
        command=command[:4] + ["<private scratch paths>"],
        stdout=result.stdout.decode("utf-8", errors="replace"),
        stderr=result.stderr.decode("utf-8", errors="replace"),
        lief_memory_mib=lief_memory_mib,
        packing="not_checked",
        file_tool="not_run",
    )
    status = audit.get("status")
    if status == "deferred_resource":
        raise DataError(
            f"LIEF exceeded its {lief_memory_mib} MiB limit; source retained for retry."
        )
    if audit.get("input_sha256") != source.sha256:
        raise DataError("The LIEF report does not match the verified RAW input.")
    key = None
    if status == "success":
        payload = output_path.read_bytes()
        output_digest = sha256(payload).hexdigest()
        if output_digest != audit.get("representation_sha256") or len(payload) != audit.get(
            "extracted_bytes"
        ):
            raise DataError("LIEF output hash differs from its report.")
        key = sharded_key(EXE_PREFIX, output_digest)
        put_exe_artifact(client, bucket, owner, key, payload)
    return {
        "status": status,
        "exe_key": key,
        "exe_sha256": audit.get("representation_sha256"),
        "exe_bytes": audit.get("extracted_bytes", 0),
        "audit": gzip.compress(json.dumps(audit, sort_keys=True).encode()),
        "seconds": round(monotonic() - started, 3),
    }


def initialize_exe_state(
    db: sqlite3.Connection,
    sources: list[RawSource],
    settings: dict[str, str],
    *,
    excluded_formats: frozenset[str] = frozenset(),
) -> None:
    """Create the durable source and outcome tables shared by EXE jobs."""
    db.executescript(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"
        "CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);"
        "CREATE TABLE source(sha256 TEXT PRIMARY KEY,source_key TEXT NOT NULL,size INTEGER NOT NULL,"
        "format TEXT NOT NULL,status TEXT NOT NULL,exe_key TEXT,exe_sha256 TEXT,exe_bytes INTEGER,"
        "audit BLOB,seconds REAL,error TEXT);"
        "CREATE INDEX source_status ON source(status,sha256);"
    )
    db.executemany("INSERT INTO settings VALUES (?,?)", settings.items())
    db.executemany(
        "INSERT INTO source(sha256,source_key,size,format,status) VALUES(?,?,?,?,?)",
        (
            (
                source.sha256,
                source.s3_key,
                source.size,
                source.detected_format,
                "skipped_non_pe_header"
                if source.detected_format in excluded_formats
                else "pending",
            )
            for source in sources
        ),
    )
    db.commit()


def read_extraction_counts(db: sqlite3.Connection) -> Counter[str]:
    return Counter(dict(db.execute("SELECT status,COUNT(*) FROM source GROUP BY status")))


def run_extraction(
    client: Any,
    bucket: str,
    owner: str,
    sources: list[RawSource],
    db: sqlite3.Connection,
    scratch: Path,
    *,
    workers: int,
    scratch_reserve: int = 0,
    lief_memory_mib: int = DEFAULT_LIEF_MEMORY_MIB,
) -> int:
    """Keep workers supplied with sources within the scratch budget and commit each outcome."""

    def attempt(source: RawSource) -> tuple[RawSource, dict[str, Any] | Exception]:
        try:
            return source, extract_source_exe(
                client, bucket, owner, source, scratch, lief_memory_mib=lief_memory_mib
            )
        except Exception as error:  # noqa: BLE001 - record per-source transfer and parser failures.
            return source, error

    counts = read_extraction_counts(db)
    total = counts.total()
    started = monotonic()
    failures = 0
    remaining = deque(sources)
    active = {}
    reserved = 0
    with ThreadPoolExecutor(workers) as pool:
        while active or (remaining and not failures):
            while remaining and len(active) < workers and not failures:
                cost = 3 * remaining[0].size
                if shutil.disk_usage(scratch).free < scratch_reserve + reserved + cost:
                    if active:
                        break
                    raise DataError("Insufficient scratch space for EXE staging and reserve.")
                active[pool.submit(attempt, remaining.popleft())] = cost
                reserved += cost
            done, _ = wait(active, return_when=FIRST_COMPLETED)
            for future in done:
                reserved -= active.pop(future)
                source, outcome = future.result()
                status = _record_outcome(db, scratch, source, outcome, counts)
                failures += status == "error"
                print(
                    json.dumps(
                        {
                            "accounted": total - counts["pending"] - counts["error"],
                            "total_sources": total,
                            "converted": counts["success"],
                            "pending": counts["pending"],
                            "errors": counts["error"],
                            "skipped_non_pe_header": counts["skipped_non_pe_header"],
                            "elapsed_seconds": round(monotonic() - started, 1),
                            "workers": workers,
                            "lief_memory_mib": lief_memory_mib,
                            "status": status,
                        }
                    ),
                    flush=True,
                )
    return failures


def _record_outcome(db, scratch, source, outcome, counts) -> str:
    previous = db.execute("SELECT status FROM source WHERE sha256=?", (source.sha256,)).fetchone()[
        0
    ]
    failed = isinstance(outcome, Exception)
    if failed:
        status = "error"
        db.execute(
            "UPDATE source SET status=?,error=? WHERE sha256=?",
            (status, f"{type(outcome).__name__}: {outcome}", source.sha256),
        )
    else:
        status = outcome["status"]
        db.execute(
            "UPDATE source SET status=?,exe_key=?,exe_sha256=?,exe_bytes=?,"
            "audit=?,seconds=?,error=NULL WHERE sha256=?",
            (
                status,
                outcome["exe_key"],
                outcome["exe_sha256"],
                outcome["exe_bytes"],
                outcome["audit"],
                outcome["seconds"],
                source.sha256,
            ),
        )
    db.commit()
    counts[previous] -= 1
    counts[status] += 1
    if not failed:
        shutil.rmtree(scratch / "staging" / source.sha256)
    return status
