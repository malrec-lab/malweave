"""Prepare the same EXE representation from each published RAW dataset."""

from collections import Counter
from contextlib import ExitStack, closing
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

import lief

from malweave.data.dataset_inventory import load_sources_csv, select_inventory_part, valid_sha256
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
    DEFAULT_LIEF_MEMORY_MIB,
    RawSource,
    initialize_exe_state,
    read_extraction_counts,
    run_extraction,
)
from malweave.data.s3_layout import (
    DATASET_RECEIPT,
    EXE_MANIFEST,
    EXE_PREFIX,
    INVENTORY,
    sharded_key,
)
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

# Source digests of the two wrappers before the memory option. The algorithm
# and worker are unchanged and still contribute their current digests below.
_PRE_MEMORY_OPTION_WRAPPERS = (
    "2c918d295d8b8adea56cedade5c861f6ee22e37f77ea6461040faa0a8209558b",
    "129457c8b51345afa27712e7650f2dac12927a501db49a1ad411a7be72dcb10f",
)


def _extractor_identity(*, legacy: bool = False) -> str:
    files = ("dataset_exe.py", "exe_extraction.py", "pe_worker.py", "pe_sections.py")
    digests = [digest(Path(__file__).with_name(name)) for name in files]
    if legacy:
        digests[:2] = _PRE_MEMORY_OPTION_WRAPPERS
    versions = [lief.__version__, *digests]
    return sha256("\n".join(versions).encode()).hexdigest()


def _settings_match(saved, expected) -> bool:
    extractor = saved.get("extractor")
    return extractor in {expected["extractor"], _extractor_identity(legacy=True)} and saved == {
        **expected,
        "extractor": extractor,
    }


def _job_path(job: Path) -> Path:
    _private_path(job, "EXE extraction job")
    job = job.expanduser().resolve()
    if not _JOB_ID.fullmatch(job.name):
        raise DataError("Job IDs use lowercase letters, digits and internal hyphens.")
    return job


def _load_sources(dataset, profile, directory=None):
    inventory = fetch_dataset(dataset, directory, profile=profile)["inventory"]
    receipt = json.loads((inventory.parent / DATASET_RECEIPT).read_bytes())
    rows, _ = load_sources_csv(dataset, inventory)
    if len(rows) != receipt["raw_sources"]:
        raise DataError("The inventory count differs from its RAW receipt.")
    sources = {
        row["sha256"]: RawSource(row["sha256"], row["key"], row["size"], etag=row["etag"])
        for row in rows
    }
    return sources, receipt


def _settings(dataset, target, inventory_hash, total, part, parts):
    return {
        "dataset": dataset,
        "input_sha256": inventory_hash,
        "destination": f"{target['ExpectedBucketOwner']}:{target['Bucket']}:representations",
        "extractor": _extractor_identity(),
        "inventory_sources": str(total),
        "part": str(part),
        "parts": str(parts),
    }


def _open_state(job: Path) -> sqlite3.Connection:
    state = job / "state.sqlite3"
    if state.is_symlink() or not state.is_file():
        raise DataError(f"Expected state.sqlite3 under EXE job {job.name}.")
    return sqlite3.connect(state.as_uri() + "?mode=ro", uri=True)


def _source_identities(sources):
    return {source.sha256: (source.s3_key, source.size) for source in sources}


def _manifest_rows(db):
    return db.execute(
        "SELECT sha256,source_key,size,status,exe_sha256,exe_key,exe_bytes,error "
        "FROM source ORDER BY sha256"
    ).fetchall()


def _manifest_content(rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(MANIFEST_FIELDS)
    writer.writerows(sorted(rows, key=lambda row: row[0]))
    return output.getvalue().encode()


def _publish_job(client, target, job, db):
    with TemporaryDirectory(prefix=".publish-", dir=job) as directory:
        path = Path(directory) / "state.sqlite3"
        with closing(sqlite3.connect(path)) as backup:
            db.backup(backup)
            backup.execute("PRAGMA journal_mode=DELETE")
            if backup.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise DataError("The EXE snapshot failed SQLite integrity checking.")
        _put_state(client, target, f"audit/jobs/{job.name}/state.sqlite3", path)


def _publish_manifest(client, target, dataset, inventory_hash, content):
    checksum = put_release_artifact(client, target, EXE_MANIFEST, content, content_type="text/csv")
    register_raw_artifacts(client, target, dataset, inventory_hash, {EXE_MANIFEST: checksum})
    return checksum


def _summary(db, settings):
    statuses = read_extraction_counts(db)
    unique, size = db.execute(
        "SELECT COUNT(DISTINCT exe_sha256),COALESCE(SUM(exe_bytes),0) "
        "FROM source WHERE status='success'"
    ).fetchone()
    return {
        "dataset": settings["dataset"],
        "inventory_sha256": settings["input_sha256"],
        "inventory_sources": int(settings["inventory_sources"]),
        "part": int(settings["part"]),
        "parts": int(settings["parts"]),
        "sources": statuses.total(),
        "statuses": dict(statuses),
        "pending": statuses["pending"],
        "errors": statuses["error"],
        "unique_exe": unique,
        "exe_bytes_before_dedup": size,
    }


def summarize_dataset_exe(job: Path) -> dict:
    """Report committed EXE state even after a controlled stop."""
    with closing(_open_state(_job_path(job))) as db:
        return _summary(db, dict(db.execute("SELECT key,value FROM settings")))


def run_dataset_exe(
    dataset: str,
    job: Path,
    *,
    profile: str | None = None,
    workers: int = 16,
    limit: int | None = None,
    resume: bool = False,
    part: int = 1,
    parts: int = 1,
    inventory_sha256: str | None = None,
    lief_memory_mib: int = DEFAULT_LIEF_MEMORY_MIB,
) -> dict:
    """Run one standalone EXE job or one non-publishing part of a pinned release."""
    if not 1 <= workers <= 64 or (limit is not None and limit < 1):
        raise DataError("Workers must be between 1 and 64 and limits must be positive.")
    if lief_memory_mib < 1:
        raise DataError("The LIEF memory limit must be positive.")
    if not 1 <= part <= parts or (parts > 1 and not valid_sha256(inventory_sha256)):
        raise DataError("Split EXE jobs require a valid part and the published inventory SHA-256.")
    job = _job_path(job)
    target = _destination(dataset)
    with job_lock(job), _s3_errors():
        state = job / "state.sqlite3"
        if state.is_symlink() or state.is_file() != resume:
            raise DataError("Use a fresh job directory, or pass --resume with its existing state.")
        if parts > 1:
            with TemporaryDirectory(prefix=".inventory-", dir=job) as directory:
                sources, receipt = _load_sources(dataset, profile, Path(directory))
        else:
            sources, receipt = _load_sources(dataset, profile)
        if receipt["phase"] != RAW_PHASE:
            raise DataError("Use the existing EXE manifest for a complete dataset release.")
        identity = receipt["digests"][INVENTORY]
        if inventory_sha256 is not None and inventory_sha256 != identity:
            raise DataError("Inventory differs from the pinned inventory SHA-256.")
        selected = [sources[sha] for sha in select_inventory_part(sources, part, parts)]
        settings = _settings(dataset, target, identity, len(sources), part, parts)
        client = _client(profile, max_pool_connections=workers)
        state.touch(mode=0o600, exist_ok=True)
        with closing(sqlite3.connect(state)) as db:
            if resume:
                try:
                    saved = dict(db.execute("SELECT key,value FROM settings"))
                    existing = {
                        sha: (key, size)
                        for sha, key, size in db.execute(
                            "SELECT sha256,source_key,size FROM source"
                        )
                    }
                except sqlite3.Error as error:
                    raise DataError("Invalid SQLite state for a shared EXE job.") from error
                if not _settings_match(saved, settings) or existing != _source_identities(
                    selected
                ):
                    raise DataError(
                        "The EXE job pins a different inventory, partition, or extractor."
                    )
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=FULL")
            else:
                initialize_exe_state(db, selected, settings)

            pending = db.execute(
                "SELECT sha256 FROM source WHERE status IN ('error','pending') "
                "ORDER BY status,sha256 LIMIT ?",
                (-1 if limit is None else limit,),
            )
            failures = run_extraction(
                client,
                target["Bucket"],
                target["ExpectedBucketOwner"],
                [sources[sha] for (sha,) in pending],
                db,
                job,
                workers=workers,
                scratch_reserve=SCRATCH_RESERVE,
                lief_memory_mib=lief_memory_mib,
            )
            result = _summary(db, settings)
            result["lief_memory_mib"] = lief_memory_mib
            if parts == 1 and not result["pending"] and not result["errors"]:
                content = _manifest_content(_manifest_rows(db))
                atomic_bytes(job / "manifest.csv", content)
                _publish_job(client, target, job, db)
                result["manifest_sha256"] = _publish_manifest(
                    client, target, dataset, identity, content
                )
            json_write(job / "summary.json", result)
            if failures:
                raise DataError(f"{failures} sources failed. Resolve the errors and resume.")
        return result


def _completed_part(db, sources):
    if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
        raise DataError("An EXE part failed SQLite integrity checking.")
    if db.execute(
        "SELECT 1 FROM source WHERE status IN ('pending','error') OR audit IS NULL LIMIT 1"
    ).fetchone():
        raise DataError("Complete all EXE part sources and resolve failures before merging.")
    rows = _manifest_rows(db)
    if {sha: (key, size) for sha, key, size, *_ in rows} != _source_identities(sources):
        raise DataError("EXE part sources differ from the pinned inventory partition.")
    for _, _, _, status, digest_value, key, size, error in rows:
        if status == "success":
            if (
                not valid_sha256(digest_value)
                or key != sharded_key(EXE_PREFIX, digest_value)
                or not isinstance(size, int)
                or size < 1
                or error is not None
            ):
                raise DataError("An EXE success row has invalid representation evidence.")
        elif digest_value is not None or key is not None or size != 0 or error is not None:
            raise DataError("An EXE skip row has invalid representation evidence.")
    return rows


def build_exe_manifest(
    dataset: str,
    jobs: list[Path],
    *,
    output_dir: Path | None = None,
    profile: str | None = None,
    publish: bool = False,
) -> dict:
    """Validate all split-job checkpoints and produce one canonical EXE manifest."""
    jobs = [_job_path(job) for job in jobs]
    if len(jobs) < 2 or len({job.name for job in jobs}) != len(jobs):
        raise DataError("Provide each EXE part once with a distinct job ID.")
    output = (output_dir or Path("data/processed/audit/releases") / dataset).expanduser().resolve()
    _private_path(output, "EXE manifest output")
    if output in jobs:
        raise DataError("Use a separate directory for the combined EXE manifest.")
    target = _destination(dataset)
    manifest = output / "manifest.csv"
    with (
        job_lock(output),
        TemporaryDirectory(prefix=".inventory-", dir=output) as directory,
        _s3_errors(),
        ExitStack() as parts_stack,
    ):
        sources, receipt = _load_sources(dataset, profile, Path(directory))
        identity = receipt["digests"][INVENTORY]
        seen = set()
        extractors = set()
        rows = []
        databases = []
        try:
            for job in jobs:
                parts_stack.enter_context(job_lock(job))
                db = parts_stack.enter_context(closing(_open_state(job)))
                saved = dict(db.execute("SELECT key,value FROM settings"))
                part = int(saved["part"])
                expected = _settings(dataset, target, identity, len(sources), part, len(jobs))
                if not _settings_match(saved, expected) or part in seen:
                    raise DataError("EXE parts overlap or pin a different inventory or extractor.")
                selected = [
                    sources[sha] for sha in select_inventory_part(sources, part, len(jobs))
                ]
                rows.extend(_completed_part(db, selected))
                seen.add(part)
                extractors.add(saved["extractor"])
                databases.append((job, db))
        except (sqlite3.Error, KeyError, TypeError, ValueError) as error:
            if isinstance(error, DataError):
                raise
            raise DataError("Invalid EXE part checkpoint or settings.") from error

        if len(extractors) != 1:
            raise DataError("Use EXE parts from the same extractor revision.")
        if len(rows) != len(sources):
            raise DataError("EXE parts must cover exactly the published inventory.")
        content = _manifest_content(rows)
        checksum = sha256(content).hexdigest()
        if manifest.is_symlink() or (manifest.exists() and manifest.read_bytes() != content):
            raise DataError("The EXE manifest output already contains a different file.")
        if not manifest.exists():
            atomic_bytes(manifest, content)
        report = {
            "dataset": dataset,
            "parts": len(jobs),
            "rows": len(rows),
            "statuses": dict(sorted(Counter(row[3] for row in rows).items())),
            "unique_exe": len({row[4] for row in rows if row[3] == "success"}),
            "output": str(manifest),
            "sha256": checksum,
        }
        if publish:
            registered = receipt["digests"].get(EXE_MANIFEST)
            if registered not in (None, checksum):
                raise DataError("The dataset receipt already pins a different EXE manifest.")
            if receipt["phase"] != RAW_PHASE:
                raise DataError("Use the existing EXE manifest for a complete dataset release.")
            client = _client(profile)
            for job, db in databases:
                _publish_job(client, target, job, db)
            _publish_manifest(client, target, dataset, identity, content)
            report["key"] = EXE_MANIFEST
        return report
