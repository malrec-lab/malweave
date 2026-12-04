"""Verify VERA archive-state reconstruction and author label separation."""

import csv
import gzip
from hashlib import sha256
import io
from zipfile import ZipFile

import pytest

from malweave.data import vera_labels
from malweave.data.storage_io import DataError


def test_vera_archive_rebuild_retains_both_occurrences_and_source_state(monkeypatch):
    current = {
        sha256(b"first").hexdigest(): (5, "active"),
        sha256(b"shared").hexdigest(): (6, "latent"),
    }
    keys = list(current)
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr("VERA Dataset/Binary Files/VERA-Active/member.bin", b"first")
        archive.writestr(f"VERA Dataset/Binary Files/VERA-Active/{keys[1]}", b"shared")
        archive.writestr(f"VERA Dataset/Binary Files/VERA-Latent/{keys[1]}", b"shared")
    with ZipFile(data) as archive:
        fingerprint = sha256()
        for entry in archive.infolist():
            fingerprint.update(
                f"{entry.filename}\0{entry.CRC}\0{entry.file_size}\0"
                f"{entry.compress_size}\0{entry.header_offset}\n".encode()
            )
        monkeypatch.setattr(vera_labels, "INDEX_SHA256", fingerprint.hexdigest())
        monkeypatch.setattr(vera_labels, "BINARY_COUNTS", {"active": 2, "latent": 1})
        payload, rebuilt = vera_labels._occurrences(archive, current)
        rows = list(csv.DictReader(gzip.decompress(payload).decode().splitlines()))
        assert [row["archive_state"] for row in rows] == ["active", "active", "latent"]
        assert rebuilt == {keys[0]: "active", keys[1]: "latent"}
        with pytest.raises(DataError, match="conflict"):
            vera_labels._occurrences(archive, {**current, keys[1]: (6, "active")})

    author = f"File Hash,Classification\n{keys[0]},Active\n{keys[1]},Failed Analysis\n".encode()
    assert vera_labels._author_states(author, set(current)) == {
        keys[0]: "active",
        keys[1]: "failed_analysis",
    }
