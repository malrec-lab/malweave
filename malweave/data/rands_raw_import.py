"""Import the official RanDS archive into the shared private S3 layout."""

from __future__ import annotations

import argparse
from base64 import b64encode
from bisect import bisect_left
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import csv
from hashlib import sha256
import io
from itertools import accumulate, pairwise
import json
from multiprocessing import get_context
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZipFile, ZipInfo

from malweave.config import CONFIGS_DIR
from malweave.data.dataset_config import load_rands_dataset_config
from malweave.data.dataset_storage import (
    RAW_PHASE,
    _client,
    _destination,
    _head_checksum,
    _private_input_dir,
    _s3_errors,
    publish_raw_release,
)
from malweave.data.rands import SHA256_PATTERN, load_rands_metadata
from malweave.data.s3_layout import (
    DATASET_RECEIPT,
    INVENTORY,
    RANDS_BENIGN,
    RANDS_RANSOMWARE,
    RAW_PREFIX,
    sharded_key,
)
from malweave.data.storage_io import DataError, atomic_bytes, digest, job_lock, json_write

ARCHIVE_ID = "19vfAgm5AnXA5BsMqERnof4iyJuJ2S5SJ"
ARCHIVE_SIZE = 109_904_564_871
ARCHIVE_URL = (
    f"https://drive.usercontent.google.com/download?id={ARCHIVE_ID}&export=download&confirm=t"
)
DEFAULT_JOB = Path("data/interim/rands/raw-import")
DATASET_CONFIG = CONFIGS_DIR / "datasets/rands-raw-2026.yaml"
METADATA = {"Benign.csv": RANDS_BENIGN, "Ransomware.csv": RANDS_RANSOMWARE}
CHUNK = 8 * 1024**2


class DriveRangeError(DataError):
    """An unavailable HTTP range that can be retried from the saved state."""


class ArchiveReader(io.RawIOBase):
    """Checked ZIP range reads with one sequential read-ahead buffer."""

    def __init__(self) -> None:
        super().__init__()
        self.position = self.start = self.requests = self.received = 0
        self.cache = b""
        self.identity: tuple[str | None, str | None] | None = None

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence not in (0, 1, 2):
            raise ValueError("Invalid ZIP seek mode.")
        position = (0, self.position, ARCHIVE_SIZE)[whence] + offset
        if position < 0:
            raise ValueError("Invalid negative ZIP offset.")
        self.position = position
        return position

    def read(self, size: int = -1) -> bytes:
        remaining = max(0, ARCHIVE_SIZE - self.position)
        if size < 0:
            size = remaining
        if size > 64 * 1024**2:
            raise DataError("The range reader requires a bounded ZIP read.")
        size = min(size, remaining)
        if not size:
            return b""
        offset = self.position - self.start
        if offset < 0 or offset + size > len(self.cache):
            start = self.position
            length = min(max(size, CHUNK), remaining)
            end = start + length - 1
            expected = f"bytes {start}-{end}/{ARCHIVE_SIZE}"
            request = Request(
                ARCHIVE_URL,
                headers={"Range": f"bytes={start}-{end}", "Accept-Encoding": "identity"},
            )
            self.requests += 1
            try:
                with urlopen(request, timeout=60) as response:
                    header = response.headers
                    if response.status != 206 or header.get("Content-Range") != expected:
                        actual = header.get("Content-Range", "missing")
                        raise DriveRangeError(
                            f"Drive did not return the requested ZIP range "
                            f"(HTTP {response.status}, expected {expected}, got {actual})."
                        )
                    if header.get("Content-Encoding", "identity") != "identity":
                        raise DataError("Drive changed the ZIP response encoding.")
                    identity = (header.get("ETag"), header.get("Last-Modified"))
                    if self.identity is not None and self.identity != identity:
                        raise DataError("Drive changed the ZIP during the run.")
                    body = response.read(length + 1)
            except HTTPError as error:
                failure = (
                    DriveRangeError
                    if error.code in {403, 408, 429, 500, 502, 503, 504}
                    else DataError
                )
                raise failure(f"Drive range read failed (HTTP {error.code}).") from error
            except (URLError, TimeoutError) as error:
                raise DriveRangeError("Drive range connection failed.") from error
            if len(body) != length:
                raise DriveRangeError("Drive returned an incomplete ZIP range.")
            self.identity = identity
            self.received += length
            self.start, self.cache = start, body
            offset = 0
        self.position += size
        return self.cache[offset : offset + size]


def _password() -> bytes:
    value = os.environ.get("MALWEAVE_RANDS_ZIP_PASSWORD")
    if not value:
        raise DataError("Set MALWEAVE_RANDS_ZIP_PASSWORD from the RanDS download instructions.")
    return value.encode("utf-8")


@contextmanager
def _archive(path: Path | None = None):
    try:
        with ArchiveReader() if path is None else path.open("rb") as stream:
            if path is not None and os.fstat(stream.fileno()).st_size != ARCHIVE_SIZE:
                raise DataError("The local ZIP size does not match the pinned RanDS archive.")
            with ZipFile(stream) as archive:
                yield archive, stream if path is None else None
    except (BadZipFile, NotImplementedError, RuntimeError) as error:
        raise DataError(f"Cannot read the RanDS ZIP: {error}") from error
    except FileNotFoundError as error:
        raise DataError(f"Cannot find the RanDS ZIP at {path}.") from error


def _members(archive: ZipFile, sources: int, shards: int) -> tuple[list[ZipInfo], str]:
    entries = {}
    for item in archive.infolist():
        if item.is_dir():
            continue
        name = item.filename
        if name in entries:
            raise DataError("Duplicate entry in the RanDS ZIP.")
        entries[name] = item
    if not METADATA.keys() <= entries.keys():
        raise DataError("The RanDS ZIP is missing its metadata CSVs.")
    raw = []
    for name, item in entries.items():
        if name in METADATA:
            continue
        parts = name.split("/")
        source = parts[-1]
        if (
            len(parts) != 3
            or parts != ["dataset", source[:2], source]
            or not SHA256_PATTERN.fullmatch(source)
            or item.file_size <= 0
        ):
            raise DataError("Unexpected RAW entry in the RanDS ZIP.")
        raw.append(item)
    if len(raw) != sources or len({item.filename.split("/")[1] for item in raw}) != shards:
        raise DataError("RanDS ZIP inventory does not match the expected release scope.")
    raw.sort(key=lambda item: item.header_offset)
    identity = sha256()
    for item in sorted(entries.values(), key=lambda value: value.header_offset):
        row = (item.filename, item.header_offset, item.CRC, item.file_size, item.compress_size)
        identity.update((json.dumps(row, separators=(",", ":")) + "\n").encode())
    return raw, identity.hexdigest()


def _parts(raw: list[ZipInfo], count: int) -> list[dict]:
    if not 1 <= count <= len(raw):
        raise DataError("Part count must be between one and the number of RAW sources.")
    offsets = [0, *accumulate(item.compress_size for item in raw)]
    boundaries = [0]
    for index in range(1, count):
        desired = bisect_left(offsets, offsets[-1] * index // count)
        boundaries.append(max(boundaries[-1] + 1, min(desired, len(raw) - count + index)))
    boundaries.append(len(raw))
    return [
        {
            "part": number,
            "start": first,
            "stop": last,
            "sources": last - first,
            "compressed_bytes": offsets[last] - offsets[first],
            "raw_bytes": sum(item.file_size for item in raw[first:last]),
        }
        for number, (first, last) in enumerate(pairwise(boundaries), 1)
    ]


def _metadata(job: Path, raw: list[ZipInfo], expected) -> dict[str, int]:
    meta = load_rands_metadata(load_rands_dataset_config(DATASET_CONFIG), job / "metadata")
    sources = {item.filename.rsplit("/", 1)[-1] for item in raw}
    if meta.class_overlap or not sources <= meta.records.keys():
        raise DataError("RanDS metadata is missing RAW records or contains conflicting labels.")
    counts = Counter(meta.records[source].label for source in sources)
    if dict(counts) != expected.labels:
        raise DataError("RanDS RAW class counts do not match the configured release.")
    return dict(sorted(counts.items()))


def plan_import(job: Path, count: int, *, archive_path: Path | None = None) -> dict:
    _private_input_dir(job)
    cfg = load_rands_dataset_config(DATASET_CONFIG)
    with job_lock(job), _archive(archive_path) as (archive, _):
        raw, index = _members(archive, cfg.expected.files, cfg.expected.shards)
        path = job / "parts.json"
        parts = _parts(raw, count)
        if path.exists():
            current = json.loads(path.read_text())
            if current["archive_index_sha256"] != index or current["parts"] != parts:
                raise DataError("This job directory already holds a different import plan.")
            _check_metadata_files(job, current)
            return current
        password = _password()
        for name in METADATA:
            atomic_bytes(job / "metadata" / name, archive.read(name, pwd=password))
        result = {
            "dataset": "rands",
            "snapshot": cfg.snapshot,
            "archive_id": ARCHIVE_ID,
            "archive_bytes": ARCHIVE_SIZE,
            "archive_index_sha256": index,
            "sources": len(raw),
            "labels": _metadata(job, raw, cfg.expected),
            "metadata_sha256": {name: digest(job / "metadata" / name) for name in METADATA},
            "parts": parts,
        }
        json_write(path, result)
        print(f"Verified {len(raw):,} ZIP members across {count} parts.")
        return result


def _check_metadata_files(job: Path, plan: dict) -> None:
    for name in METADATA:
        if digest(job / "metadata" / name) != plan["metadata_sha256"][name]:
            raise DataError(f"The local {name} differs from the import plan.")


def _load_plan(job: Path, archive: ZipFile) -> tuple[dict, list[ZipInfo]]:
    plan = json.loads((job / "parts.json").read_text())
    cfg = load_rands_dataset_config(DATASET_CONFIG)
    raw, index = _members(archive, cfg.expected.files, cfg.expected.shards)
    if (
        plan.get("archive_id") != ARCHIVE_ID
        or plan.get("archive_bytes") != ARCHIVE_SIZE
        or plan.get("snapshot") != cfg.snapshot
        or plan.get("archive_index_sha256") != index
        or plan.get("parts") != _parts(raw, len(plan["parts"]))
    ):
        raise DataError("The ZIP index or part boundaries differ from parts.json.")
    return plan, raw


def _code(error) -> str:
    return error.response["Error"]["Code"]


def _require_import_bucket(client, target) -> None:
    from botocore.exceptions import ClientError

    try:
        client.head_object(**target, Key=DATASET_RECEIPT)
    except ClientError as error:
        if _code(error) not in {"404", "NoSuchKey", "NotFound"}:
            raise
    else:
        raise DataError("The RanDS bucket already has a publication receipt.")


def _list_raw(client, target) -> dict:
    return {
        row["Key"]: (row["Size"], row["ETag"])
        for page in client.get_paginator("list_objects_v2").paginate(
            **target, Prefix=f"{RAW_PREFIX}/"
        )
        for row in page.get("Contents", ())
    }


def _confirmed_object(client, target, key: str, size: int, expected: str) -> str:
    head = client.head_object(**target, Key=key, ChecksumMode="ENABLED")
    if head["ContentLength"] != size or _head_checksum(head) != expected:
        raise DataError("An existing S3 object differs from the verified source.")
    return head["ETag"]


def _put_once(client, target, key: str, content, size: int, expected: str) -> tuple[str, bool]:
    from botocore.exceptions import ClientError

    checksum = b64encode(bytes.fromhex(expected)).decode("ascii")
    try:
        response = client.put_object(
            **target,
            Key=key,
            Body=content,
            ContentLength=size,
            ChecksumSHA256=checksum,
            IfNoneMatch="*",
        )
    except ClientError as error:
        if _code(error) not in {"PreconditionFailed", "412"}:
            raise
        return _confirmed_object(client, target, key, size, expected), False
    if response.get("ChecksumSHA256") != checksum:
        return _confirmed_object(client, target, key, size, expected), True
    return response["ETag"], True


def _copy_member(archive: ZipFile, item: ZipInfo, destination, password: bytes) -> str:
    check = sha256()
    with archive.open(item, pwd=password) as member:
        for block in iter(lambda: member.read(CHUNK), b""):
            check.update(block)
            destination.write(block)
    if destination.tell() != item.file_size:
        raise DataError("Decompressed ZIP member size differs from the index.")
    destination.seek(0)
    return check.hexdigest()


def _state_identity(plan: dict, part: int, target: dict) -> str:
    return json.dumps(
        {
            "archive_index_sha256": plan["archive_index_sha256"],
            "parts": len(plan["parts"]),
            "part": part,
            "target": target,
        },
        sort_keys=True,
    )


def _part_dir(job: Path, part: int) -> Path:
    return job / f"part-{part:02}"


def _open_state(path: Path, identity: str) -> sqlite3.Connection:
    path.touch(mode=0o600, exist_ok=True)
    db = sqlite3.connect(path)
    try:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS identity (value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS source (sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL,
              etag TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS failure (sha256 TEXT PRIMARY KEY, stage TEXT NOT NULL);
            """
        )
        bound = db.execute("SELECT value FROM identity").fetchone()
        if bound is None:
            with db:
                db.execute("INSERT INTO identity VALUES (?)", (identity,))
        elif bound != (identity,):
            raise DataError("The part state belongs to a different source or destination.")
        return db
    except Exception:
        db.close()
        raise


def _run_parts(job, parts, *, profile, limit, max_seconds, workers, archive_path, extract_workers):
    _private_input_dir(job)
    if not 1 <= workers <= 64 or any(
        value is not None and value < 1 for value in (limit, max_seconds)
    ):
        raise DataError("Limits must be positive and workers must be between 1 and 64.")
    if not 1 <= extract_workers <= workers:
        raise DataError("Extraction workers must be between one and the number of S3 workers.")
    if extract_workers > 1 and archive_path is None:
        raise DataError("Parallel extraction requires a local ZIP file.")
    with _archive(archive_path) as (archive, reader), _s3_errors():
        plan, raw = _load_plan(job, archive)
        client, target = _client(profile, max_pool_connections=workers), _destination("rands")
        _require_import_bucket(client, target)
        stored = _list_raw(client, target)
        for part in parts:
            if not 1 <= part <= len(plan["parts"]):
                raise DataError("Part number is outside the import plan.")
            current = plan["parts"][part - 1]
            selected = raw[current["start"] : current["stop"]]
            part_dir = _part_dir(job, part)
            print(f"Part {part:02} | {len(selected):,} sources | {workers} S3 workers", flush=True)
            with (
                job_lock(part_dir),
                closing(
                    _open_state(part_dir / "state.sqlite3", _state_identity(plan, part, target))
                ) as db,
            ):
                stats = _import_members(
                    archive,
                    selected,
                    db,
                    client,
                    target,
                    reader,
                    job,
                    limit,
                    max_seconds,
                    workers,
                    stored,
                    archive_path=archive_path,
                    extract_workers=extract_workers,
                )
            yield {"part": part, **stats}


def run_import_part(
    job: Path,
    part: int,
    *,
    profile: str | None = None,
    limit: int | None = None,
    max_seconds: int | None = None,
    workers: int = 16,
    archive_path: Path | None = None,
    extract_workers: int = 1,
) -> dict:
    with closing(
        _run_parts(
            job,
            (part,),
            profile=profile,
            limit=limit,
            max_seconds=max_seconds,
            workers=workers,
            archive_path=archive_path,
            extract_workers=extract_workers,
        )
    ) as results:
        return next(results)


def _retryable_transport(error: DataError) -> bool:
    from botocore.exceptions import (
        ClientError,
        ConnectionClosedError,
        ConnectTimeoutError,
        EndpointConnectionError,
        ReadTimeoutError,
    )

    if isinstance(error, DriveRangeError):
        return True
    cause = error.__cause__
    if isinstance(
        cause,
        (ConnectionClosedError, ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError),
    ):
        return True
    return isinstance(cause, ClientError) and _code(cause) in {
        "InternalError",
        "RequestTimeout",
        "ServiceUnavailable",
        "SlowDown",
    }


def run_import_all(
    job: Path,
    *,
    profile: str | None = None,
    workers: int = 16,
    archive_path: Path | None = None,
    extract_workers: int = 1,
) -> dict:
    """Continue all planned parts from local state and verified S3 objects."""
    _private_input_dir(job)
    results = []
    wait = 60
    with job_lock(job):
        plan = json.loads((job / "parts.json").read_text())
        part_count = len(plan["parts"])
        while len(results) < part_count:
            remaining = range(len(results) + 1, part_count + 1)
            try:
                for result in _run_parts(
                    job,
                    remaining,
                    profile=profile,
                    limit=None,
                    max_seconds=None,
                    workers=workers,
                    archive_path=archive_path,
                    extract_workers=extract_workers,
                ):
                    results.append(result)
                    wait = 60
                    print(
                        f"Part {result['part']:02} complete | {result['verified']:,} verified | "
                        f"{result['newly_uploaded']:,} newly uploaded",
                        flush=True,
                    )
            except DataError as error:
                if not _retryable_transport(error):
                    raise
                print(f"{error} Retrying in {wait} seconds from saved state.", flush=True)
                sleep(wait)
                wait = min(2 * wait, 300)
    return {"parts": results, "verified": sum(result["verified"] for result in results)}


def _transfer_source(client, target, source, size, scratch):
    key = sharded_key(RAW_PREFIX, source)
    if scratch is None:
        return _confirmed_object(client, target, key, size, source), False
    with scratch:
        return _put_once(client, target, key, scratch, size, source)


_extract_archive: ZipFile | None = None
_extract_password: bytes


def _open_extraction_worker(path: Path, password: bytes) -> None:
    global _extract_archive, _extract_password
    _extract_archive = ZipFile(path)
    _extract_password = password


def _extract_local_member(filename: str, scratch: Path) -> Path:
    archive = _extract_archive
    if archive is None:
        raise RuntimeError("Local ZIP extraction worker was not initialized.")
    item = archive.getinfo(filename)
    with scratch.open("xb") as destination:
        if (
            _copy_member(archive, item, destination, _extract_password)
            != filename.rsplit("/", 1)[-1]
        ):
            raise DataError("RAW member SHA-256 differs from its ZIP filename.")
    return scratch


class LocalExtractionError(DataError):
    """A local ZIP member failed before upload."""


def _upload_extraction(client, target, source, size, extraction):
    try:
        path = extraction.result()
    except Exception as error:
        raise LocalExtractionError(str(error)) from error
    try:
        return _transfer_source(client, target, source, size, path.open("rb"))
    finally:
        path.unlink(missing_ok=True)


def _import_members(
    archive,
    selected,
    db,
    client,
    target,
    reader,
    job,
    limit,
    max_seconds,
    workers,
    stored,
    *,
    archive_path=None,
    extract_workers=1,
):
    saved = {row[0]: (row[1], row[2]) for row in db.execute("SELECT * FROM source")}
    pending = deque()
    fresh = verified = uploaded = attempts = 0
    start = monotonic()
    password = _password()

    def collect():
        nonlocal fresh, verified, uploaded
        future, source, size, stage = pending.popleft()
        try:
            etag, created = future.result()
            with db:
                db.execute("INSERT OR REPLACE INTO source VALUES (?, ?, ?)", (source, size, etag))
                db.execute("DELETE FROM failure WHERE sha256=?", (source,))
        except Exception as error:  # noqa: BLE001 - persist worker failures
            if isinstance(error, LocalExtractionError):
                stage = "extract_and_hash"
            with db:
                db.execute("INSERT OR REPLACE INTO failure VALUES (?, ?)", (source, stage))
            return error
        verified += 1
        if created:
            fresh += 1
            uploaded += size
        if verified % 25 == 0:
            elapsed = monotonic() - start
            print(
                f"{verified:,}/{len(selected):,} verified | {fresh:,} newly uploaded | "
                f"{uploaded / 1e9:.3f} GB | {reader.requests if reader else 0:,} Drive requests | "
                f"{uploaded / 1e6 / max(elapsed, 0.01):.2f} MB/s | {elapsed:.1f}s",
                flush=True,
            )
        return None

    with ExitStack() as stack:
        extraction = None
        if extract_workers > 1:
            work = Path(stack.enter_context(TemporaryDirectory(prefix="rands-extract-", dir=job)))
            extraction = stack.enter_context(
                ProcessPoolExecutor(
                    max_workers=extract_workers,
                    mp_context=get_context("spawn"),
                    initializer=_open_extraction_worker,
                    initargs=(archive_path, password),
                )
            )
            print(f"Local ZIP extraction processes: {extract_workers}", flush=True)
        executor = stack.enter_context(ThreadPoolExecutor(max_workers=workers))
        failure = None
        try:
            for item in selected:
                if max_seconds is not None and monotonic() - start >= max_seconds:
                    break
                source = item.filename.rsplit("/", 1)[-1]
                key = sharded_key(RAW_PREFIX, source)
                existing = stored.get(key)
                if (
                    existing is not None
                    and existing == saved.get(source)
                    and existing[0] == item.file_size
                ):
                    verified += 1
                    continue
                if limit is not None and attempts >= limit:
                    break
                if len(pending) == workers:
                    error = collect()
                    if error is not None:
                        raise error
                scratch = None
                stage = "verify_existing"
                try:
                    if existing is None and extraction is not None:
                        stage = "put_object"
                        extracted = extraction.submit(
                            _extract_local_member, item.filename, work / source
                        )
                        future = executor.submit(
                            _upload_extraction, client, target, source, item.file_size, extracted
                        )
                        attempts += 1
                    else:
                        if existing is None:
                            stage = "extract_and_hash"
                            scratch = TemporaryFile(dir=job)  # noqa: SIM115 - transferred to worker
                            if _copy_member(archive, item, scratch, password) != source:
                                raise DataError(
                                    "RAW member SHA-256 differs from its ZIP filename."
                                )
                            attempts += 1
                            stage = "put_object"
                        future = executor.submit(
                            _transfer_source, client, target, source, item.file_size, scratch
                        )
                except BaseException:
                    if scratch is not None:
                        scratch.close()
                    with db:
                        db.execute("INSERT OR REPLACE INTO failure VALUES (?, ?)", (source, stage))
                    raise
                pending.append((future, source, item.file_size, stage))
        except BaseException as error:  # noqa: BLE001 - drain completed PUTs before exit
            failure = error
        while pending:
            error = collect()
            if failure is None:
                failure = error
        if failure is not None:
            raise failure

    return {
        "sources": len(selected),
        "workers": workers,
        "verified": verified,
        "pending": len(selected) - verified,
        "newly_uploaded": fresh,
        "uploaded_bytes": uploaded,
        "drive_requests": reader.requests if reader else 0,
        "drive_bytes": reader.received if reader else 0,
        "elapsed_seconds": round(monotonic() - start, 2),
    }


def _part_records(job: Path, plan: dict, target: dict) -> dict:
    records = {}
    for entry in plan["parts"]:
        part = entry["part"]
        path = _part_dir(job, part) / "state.sqlite3"
        if not path.is_file():
            raise DataError(f"Part {part:02} is missing its state.sqlite3.")
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            bound = db.execute("SELECT value FROM identity").fetchone()
            if bound != (_state_identity(plan, part, target),):
                raise DataError(f"Part {part:02} has the wrong import identity.")
            rows = db.execute("SELECT sha256, size, etag FROM source").fetchall()
        if len(rows) != entry["sources"]:
            raise DataError(f"Part {part:02} is incomplete: {len(rows)} of {entry['sources']}.")
        for source, size, etag in rows:
            if not SHA256_PATTERN.fullmatch(source) or source in records or size < 1 or not etag:
                raise DataError("Part state contains an invalid or repeated RAW source.")
            records[source] = (size, etag)
    return records


def finalize_import(job: Path, *, profile: str | None = None) -> dict:
    """Publish RAW inputs after the independently verified part states reconcile."""
    _private_input_dir(job)
    with job_lock(job), _s3_errors():
        plan = json.loads((job / "parts.json").read_text())
        cfg = load_rands_dataset_config(DATASET_CONFIG)
        if (plan["archive_id"], plan["snapshot"], plan["sources"]) != (
            ARCHIVE_ID,
            cfg.snapshot,
            cfg.expected.files,
        ):
            raise DataError("Import plan does not match the pinned RanDS release.")
        _check_metadata_files(job, plan)
        client, target = _client(profile), _destination("rands")
        records = _part_records(job, plan, target)
        expected = {sharded_key(RAW_PREFIX, source): pair for source, pair in records.items()}
        if len(records) != cfg.expected.files or _list_raw(client, target) != expected:
            raise DataError("S3 RAW object sizes or ETags differ from the verified part states.")
        meta = load_rands_metadata(cfg, job / "metadata")
        if meta.class_overlap or not records.keys() <= meta.records.keys():
            raise DataError("RAW keys do not match unambiguous RanDS labels.")
        counts = Counter(meta.records[source].label for source in records)
        if dict(counts) != cfg.expected.labels:
            raise DataError("RAW class counts differ from the pinned RanDS release.")
        output = io.StringIO(newline="")
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(("sha256", "label", "s3_key", "size", "etag"))
        for source, (size, etag) in sorted(records.items()):
            writer.writerow(
                (source, meta.records[source].label, sharded_key(RAW_PREFIX, source), size, etag)
            )
        inventory = output.getvalue().encode()
        inventory_sha256 = publish_raw_release(
            client,
            target,
            "rands",
            inventory=inventory,
            raw_sources=len(records),
            raw_bytes=sum(size for size, _ in records.values()),
            scope={
                "archive_id": ARCHIVE_ID,
                "archive_index_sha256": plan["archive_index_sha256"],
                "snapshot": cfg.snapshot,
                "labels": dict(counts),
            },
            metadata={
                key: (job / "metadata" / name).read_bytes() for name, key in METADATA.items()
            },
        )
        atomic_bytes(job / INVENTORY, inventory)
        return {
            "sources": len(records),
            "labels": dict(counts),
            "inventory_sha256": inventory_sha256,
            "phase": RAW_PHASE,
        }


def add_parser(commands) -> None:
    parser = commands.add_parser("rands-import-raw", help="Import official RanDS RAW PE into S3.")
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("plan", "run", "finalize"):
        command = actions.add_parser(name)
        command.add_argument("--job-dir", type=Path, default=DEFAULT_JOB)
        if name == "plan":
            command.add_argument("--parts", type=int, default=10)
        if name in {"plan", "run"}:
            command.add_argument(
                "--archive", type=Path, help="Read the pinned ZIP from local disk."
            )
        if name in {"run", "finalize"}:
            command.add_argument(
                "--profile", help="AWS profile. Defaults to the AWS credential chain."
            )
        if name == "run":
            scope = command.add_mutually_exclusive_group(required=True)
            scope.add_argument("--part", type=int, help="Resume one planned part.")
            scope.add_argument(
                "--all", action="store_true", help="Resume every planned part locally."
            )
            command.add_argument("--limit", type=int, help="Maximum newly uploaded sources.")
            command.add_argument("--workers", type=int, default=16, help="Concurrent S3 workers.")
            command.add_argument(
                "--extract-workers",
                type=int,
                default=1,
                help="Use this many processes to decrypt local ZIP members.",
            )
            command.add_argument(
                "--max-seconds", type=int, help="Pause between files at this time limit."
            )


def dispatch(args: argparse.Namespace) -> dict:
    if args.action == "plan":
        return plan_import(args.job_dir, args.parts, archive_path=args.archive)
    if args.action == "run":
        if args.all:
            if args.limit is not None or args.max_seconds is not None:
                raise DataError("Use --part for a bounded run.")
            return run_import_all(
                args.job_dir,
                profile=args.profile,
                workers=args.workers,
                archive_path=args.archive,
                extract_workers=args.extract_workers,
            )
        return run_import_part(
            args.job_dir,
            args.part,
            profile=args.profile,
            limit=args.limit,
            max_seconds=args.max_seconds,
            workers=args.workers,
            archive_path=args.archive,
            extract_workers=args.extract_workers,
        )
    return finalize_import(args.job_dir, profile=args.profile)
