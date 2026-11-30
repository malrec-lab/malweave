"""Read the common RAW inventory and join dataset-specific source labels."""

from collections.abc import Iterable
import csv
from hashlib import sha256
import json
from pathlib import Path

from malweave.data.dataset_specs import AuditLabels, dataset_bucket, dataset_spec
from malweave.data.dataset_storage import dataset_input_dir
from malweave.data.s3_layout import INVENTORY, RAW_PREFIX, account_id, sharded_key
from malweave.data.storage_io import DataError


def valid_sha256(value: str) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def source_rows_digest(rows: Iterable[dict]) -> str:
    canonical = json.dumps(sorted(rows, key=lambda r: r["sha256"]), sort_keys=True)
    return sha256(canonical.encode()).hexdigest()


def select_inventory_part(sources: Iterable[str], part: int, parts: int) -> list[str]:
    """Select a balanced, one-based round-robin part in sorted SHA-256 order."""
    ordered = sorted(sources)
    if not 1 <= part <= parts <= len(ordered):
        raise DataError(
            "Use a part between 1 and the number of parts, with at most one per source."
        )
    return ordered[part - 1 :: parts]


def load_sources_csv(
    dataset: str, inventory: Path | None = None
) -> tuple[list[dict], dict[str, int]]:
    """Load the dataset's flat sources CSV (the single per-dataset inventory file).

    Required columns: ``sha256, s3_key, size, etag``; optional: ``label``,
    ``clr_present``. Everything else the audit needs is derived here.
    """
    spec = dataset_spec(dataset)
    path = inventory if inventory is not None else dataset_input_dir(dataset) / INVENTORY
    if not path.exists():
        raise DataError(f"missing sources CSV for {dataset!r}: {path}")
    rows: list[dict] = []
    excluded: dict[str, int] = {}
    seen: set[str] = set()
    bucket = dataset_bucket(dataset, account_id())
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not {"sha256", "s3_key", "size", "etag"}.issubset(reader.fieldnames or ()):
            raise DataError("Inventory requires sha256, s3_key, size and etag columns.")
        for row in reader:
            sha = row["sha256"]
            if not valid_sha256(sha):
                raise DataError(f"{dataset} source with invalid sha256: {sha!r}")
            if sha in seen:
                raise DataError(f"duplicate {dataset} sha256: {sha}")
            key, size, etag = row["s3_key"], row["size"], row["etag"]
            if key != sharded_key(RAW_PREFIX, sha):
                raise DataError("Use the published S3 inventory with canonical RAW keys.")
            if (
                not size
                or not size.isascii()
                or not size.isdecimal()
                or int(size) < 1
                or not etag
                or not etag.strip()
            ):
                raise DataError("Inventory rows require a positive size and pinned ETag.")
            seen.add(sha)
            rows.append(
                {
                    "dataset": dataset,
                    "sha256": sha,
                    "bucket": bucket,
                    "key": key,
                    "size": int(size),
                    "etag": etag,
                    "label": row.get("label") or None,
                    "extra": {
                        k: v
                        for k, v in row.items()
                        if k not in {"sha256", "s3_key", "size", "etag", "label"}
                    },
                }
            )
    if not rows:
        raise DataError("The S3 inventory is empty.")
    if spec.excluded_non_pe:
        excluded["non_pe_formats"] = spec.excluded_non_pe
    return rows, excluded


def join_audit_labels(rows: list[dict], path: Path, definition: AuditLabels) -> None:
    """Attach labels described by a dataset spec without changing source identities."""
    wanted = {row["sha256"] for row in rows}
    labels = {}
    with path.open(newline="", encoding="utf-8-sig") as stream:
        table = csv.DictReader(stream)
        fields = {"sha256", definition.label_column, *definition.extra_columns}
        if not fields <= set(table.fieldnames or ()):
            raise DataError("The audit label CSV differs from the registered column schema.")
        for row in table:
            digest = row["sha256"]
            label = row[definition.label_column]
            if digest in labels:
                raise DataError("Duplicate SHA-256 in audit labels.")
            if label not in definition.allowed_labels:
                raise DataError("An audit label differs from the registered label values.")
            labels[digest] = row
    if labels.keys() != wanted:
        raise DataError("The audit labels must cover the same inventory.")
    for row in rows:
        item = labels[row["sha256"]]
        row["label"] = item[definition.label_column]
        row["extra"].update({key: item[key] for key in definition.extra_columns})
