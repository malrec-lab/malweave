"""Build and publish one inventory-complete table from finished audit jobs."""

import csv
from hashlib import sha256
import io
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from malweave.data.audit_reporting import METHOD, export_dataset_audit, read_audit_state
from malweave.data.dataset_die import export_dataset_die
from malweave.data.dataset_storage import (
    AUDIT_TABLES,
    RAW_PHASE,
    _client,
    _destination,
    _download,
    _release,
    _s3_errors,
    inventory_identities,
    put_release_artifact,
    register_raw_artifacts,
    validate_audit_job,
)
from malweave.data.s3_layout import INVENTORY
from malweave.data.storage_io import DataError, atomic_bytes, job_lock
from malweave.training.contracts import _private_path


def _combine_jobs(dataset, method, jobs, identities, scratch: Path) -> bytes:
    expected = "dataset-die" if method == "packing" else METHOD
    export = export_dataset_die if method == "packing" else export_dataset_audit
    protocol = None
    header = None
    records: dict[str, list[str]] = {}
    for index, job in enumerate(jobs):
        _private_path(job, "audit job")
        if not (job / "state.sqlite3").is_file():
            raise DataError(f"No audit database under {job}.")
        part = scratch / f"part-{index}.csv"
        with job_lock(job), read_audit_state(job) as state:
            actual, settings = validate_audit_job(state, job, dataset, identities)
            if actual != expected:
                raise DataError(f"Audit job {job.name} has a different workflow.")
            if protocol is not None and settings != protocol:
                raise DataError("Audit jobs use different tool or classifier settings.")
            protocol = settings
            export(job, part)
        with part.open(newline="", encoding="utf-8") as stream:
            reader = csv.reader(stream)
            fields = next(reader)
            if header is not None and fields != header:
                raise DataError("Audit exports use different columns.")
            header = fields
            for row in reader:
                source = row[1]
                if source in records:
                    raise DataError("Audit job selections overlap. Use disjoint parts.")
                records[source] = row
        part.unlink()
    if records.keys() != identities.keys():
        missing = len(identities.keys() - records.keys())
        raise DataError(f"Audit jobs must cover the published inventory. Missing: {missing}.")

    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(records[source] for source in sorted(records))
    return output.getvalue().encode()


def build_audit_table(
    dataset: str,
    method: str,
    jobs: list[Path],
    *,
    output_dir: Path | None = None,
    profile: str | None = None,
    publish: bool = False,
) -> dict:
    """Materialize a reviewed CSV and optionally register it on S3."""
    if method not in AUDIT_TABLES or not jobs:
        raise DataError("Select an audit method and at least one completed job directory.")
    key = AUDIT_TABLES[method]
    directory = (output_dir or Path("data/processed/audit/releases") / dataset).expanduser()
    output = directory / Path(key).name
    _private_path(output, "audit release CSV")
    destination = _destination(dataset)
    with job_lock(directory), TemporaryDirectory(dir=directory) as temporary, _s3_errors():
        client = _client(profile)
        _, receipt = _release(client, destination, dataset)
        inventory_hash = receipt["digests"][INVENTORY]
        scratch = Path(temporary)
        inventory = scratch / INVENTORY
        _download(client, destination, INVENTORY, inventory, inventory_hash)
        identities = inventory_identities(inventory)
        if len(identities) != receipt.get("raw_sources", len(identities)):
            raise DataError("The published inventory count differs from its receipt.")
        try:
            content = _combine_jobs(dataset, method, jobs, identities, scratch)
        except (sqlite3.Error, KeyError, TypeError) as exc:
            raise DataError("Invalid audit job database or inventory.") from exc
        if output.is_symlink() or (output.exists() and output.read_bytes() != content):
            raise DataError("The audit table path already contains a different file.")
        if not output.exists():
            atomic_bytes(output, content)

        report = {
            "dataset": dataset,
            "audit": method,
            "rows": len(identities),
            "output": str(output),
        }
        if publish:
            expected = receipt["digests"].get(key)
            if expected is not None and expected != sha256(content).hexdigest():
                raise DataError("The dataset receipt already pins a different audit table.")
            checksum = put_release_artifact(
                client, destination, key, content, content_type="text/csv"
            )
            if receipt["phase"] == RAW_PHASE:
                register_raw_artifacts(
                    client, destination, dataset, inventory_hash, {key: checksum}
                )
            report.update(key=key, sha256=checksum)
    return report
