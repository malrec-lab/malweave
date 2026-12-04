"""Dataset registration for the shared storage, audit and EXE workflows."""

from dataclasses import dataclass

from malweave.data.s3_layout import (
    RANDS_BENIGN,
    RANDS_RANSOMWARE,
    RAWMAL_LABELS,
    VERA_LABELS,
    VERA_OCCURRENCES,
)
from malweave.data.storage_io import DataError


@dataclass(frozen=True)
class AuditLabels:
    """How to join an optional source-specific label table by SHA-256."""

    artifact: str
    label_column: str
    allowed_labels: frozenset[str]
    extra_columns: tuple[str, ...] = ()


@dataclass(frozen=True)
class DatasetSpec:
    """Release properties that do not belong in the shared processing logic."""

    bucket_slug: str
    raw_sources: int | None
    artifacts: tuple[tuple[str, str], ...] = ()
    audit_labels: AuditLabels | None = None
    excluded_non_pe: int = 0


DATASET_SPECS = {
    "rands": DatasetSpec(
        "rands",
        215404,
        artifacts=(("rands-benign", RANDS_BENIGN), ("rands-ransomware", RANDS_RANSOMWARE)),
    ),
    "vera": DatasetSpec(
        "vera",
        38282,
        artifacts=(("vera-classification", VERA_LABELS), ("vera-occurrences", VERA_OCCURRENCES)),
    ),
    "rawmal": DatasetSpec(
        "rawmal-tf",
        78934,
        artifacts=(("rawmal-labels", RAWMAL_LABELS),),
        audit_labels=AuditLabels(
            "rawmal-labels",
            "branch",
            frozenset({"type", "family"}),
            ("type_labels", "family_labels"),
        ),
        excluded_non_pe=110017,
    ),
    "assemblage": DatasetSpec("assemblage", 86593),
    "binary-30k": DatasetSpec("binary-30k", None),
    "winbindex": DatasetSpec(
        "winbindex",
        None,
        artifacts=(
            ("winbindex-cohort", "metadata/cohort.csv"),
            ("winbindex-acquisition", "metadata/acquisition.json"),
        ),
    ),
}


def dataset_spec(dataset: str) -> DatasetSpec:
    try:
        return DATASET_SPECS[dataset]
    except KeyError as error:
        raise DataError(
            f"Unknown dataset {dataset!r}. Registered datasets: {', '.join(DATASET_SPECS)}."
        ) from error


def dataset_bucket(dataset: str, owner: str) -> str:
    return f"malweave-{dataset_spec(dataset).bucket_slug}-{owner}"
