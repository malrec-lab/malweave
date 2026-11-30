"""Rebuild VERA archive-state provenance from the pinned Zenodo release."""

from collections import Counter, defaultdict
from contextlib import closing
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from malweave.data.dataset_inventory import load_sources_csv
from malweave.data.dataset_storage import (
    RAW_PHASE,
    _client,
    _destination,
    _head_checksum,
    _s3_errors,
    fetch_dataset,
    put_release_artifact,
    register_raw_artifacts,
)
from malweave.data.s3_layout import DATASET_RECEIPT, INVENTORY, VERA_LABELS, VERA_OCCURRENCES
from malweave.data.storage_io import DataError

BINARY_ROOT = ("VERA Dataset", "Binary Files")
ARCHIVE_STATES = {"VERA-Active": "active", "VERA-Latent": "latent"}
BINARY_COUNTS = {"active": 15448, "latent": 22837}
INDEX_SHA256 = "ad1d64ec9f82b33e209a408014ef0be2d71988e9cc7222ddfd2c617395dae38e"


def _occurrences(archive: ZipFile, inventory: dict[str, tuple[int, str]]) -> tuple[bytes, dict]:
    entries = sorted(
        (
            entry
            for entry in archive.infolist()
            if not entry.is_dir() and PurePosixPath(entry.filename).parts[:2] == BINARY_ROOT
        ),
        key=lambda entry: entry.header_offset,
    )
    fingerprint = sha256()
    for entry in entries:
        fingerprint.update(
            f"{entry.filename}\0{entry.CRC}\0{entry.file_size}\0"
            f"{entry.compress_size}\0{entry.header_offset}\n".encode()
        )
    if fingerprint.hexdigest() != INDEX_SHA256:
        raise DataError("The VERA binary index differs from Zenodo record 17904705.")

    counts: Counter[str] = Counter()
    states: dict[str, set[str]] = defaultdict(set)
    identities: dict[str, tuple[int, int]] = {}
    archive_paths: set[str] = set()
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(("sha256", "archive_path", "archive_state", "size"))
    for entry in entries:
        path = PurePosixPath(entry.filename)
        if (
            len(path.parts) < 4
            or path.parts[2] not in ARCHIVE_STATES
            or str(path) in archive_paths
        ):
            raise DataError("Unexpected VERA binary location or duplicate archive path.")
        archive_paths.add(str(path))
        state = ARCHIVE_STATES[path.parts[2]]
        source_sha = path.name
        if len(source_sha) != 64 or any(c not in "0123456789abcdef" for c in source_sha):
            calc = sha256()
            with archive.open(entry) as stream:
                while block := stream.read(1024**2):
                    calc.update(block)
            source_sha = calc.hexdigest()
        if source_sha not in inventory or inventory[source_sha][0] != entry.file_size:
            raise DataError("A VERA archive entry does not match the published RAW inventory.")
        signature = (entry.file_size, entry.CRC)
        if identities.setdefault(source_sha, signature) != signature:
            raise DataError("Repeated VERA identities have different archive sizes or CRCs.")
        states[source_sha].add(state)
        counts[state] += 1
        writer.writerow((source_sha, entry.filename, state, entry.file_size))
    if counts != BINARY_COUNTS or states.keys() != inventory.keys():
        raise DataError("The VERA archive-state records do not cover the canonical RAW inventory.")

    labels = {
        digest: "latent" if "latent" in memberships else "active"
        for digest, memberships in states.items()
    }
    if any(inventory[digest][1] != state for digest, state in labels.items()):
        raise DataError("Rebuilt VERA archive states conflict with the published label column.")
    compressed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0) as stream:
        stream.write(out.getvalue().encode())
    return compressed.getvalue(), labels


def _author_states(content: bytes, selected: set[str]) -> dict[str, str]:
    states = {}
    with io.StringIO(content.decode("utf-8-sig"), newline="") as stream:
        rows = csv.DictReader(stream)
        if not {"File Hash", "Classification"} <= set(rows.fieldnames or ()):
            raise DataError("The VERA author table lacks its published columns.")
        for row in rows:
            digest = row["File Hash"].strip().lower()
            if digest not in selected:
                continue
            label = row["Classification"].strip().lower().replace(" ", "_")
            if digest in states or label not in {"active", "latent", "failed_analysis"}:
                raise DataError("The VERA author table contains a repeated or unknown RAW state.")
            states[digest] = label
    if states.keys() != selected:
        raise DataError("The author classification table does not cover the VERA RAW inventory.")
    return states


def sync_vera_labels(archive: ZipFile, *, profile: str | None = None) -> dict:
    """Publish verified archive occurrences and register the separate author classification."""
    client, target = _client(profile), _destination("vera")
    with TemporaryDirectory(prefix="vera-labels-") as directory, _s3_errors():
        inventory = fetch_dataset("vera", Path(directory), profile=profile)["inventory"]
        receipt = json.loads((inventory.parent / DATASET_RECEIPT).read_bytes())
        if receipt["phase"] != RAW_PHASE:
            raise DataError("Rebuilding VERA labels requires the canonical RAW receipt.")
        rows, _ = load_sources_csv("vera", inventory)
        occurrences, archive_labels = _occurrences(
            archive, {row["sha256"]: (row["size"], row["label"]) for row in rows}
        )
        author_checksum = _head_checksum(
            client.head_object(**target, Key=VERA_LABELS, ChecksumMode="ENABLED")
        )
        with closing(client.get_object(**target, Key=VERA_LABELS)["Body"]) as stream:
            author_content = stream.read()
        if sha256(author_content).hexdigest() != author_checksum:
            raise DataError("The VERA author classification CSV differs from its S3 checksum.")
        author_states = _author_states(author_content, set(archive_labels))
        occurrence_checksum = put_release_artifact(
            client, target, VERA_OCCURRENCES, occurrences, content_type="application/gzip"
        )
        register_raw_artifacts(
            client,
            target,
            "vera",
            receipt["digests"][INVENTORY],
            {VERA_OCCURRENCES: occurrence_checksum, VERA_LABELS: author_checksum},
        )
    return {
        "sources": len(archive_labels),
        "archive_occurrences": sum(BINARY_COUNTS.values()),
        "archive_labels": dict(Counter(archive_labels.values())),
        "author_classifications": dict(Counter(author_states.values())),
        "state_differences": sum(
            archive_labels[digest] != label for digest, label in author_states.items()
        ),
    }
