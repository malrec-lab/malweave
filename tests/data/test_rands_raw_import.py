"""Synthetic recovery tests for the RanDS RAW importer."""

from base64 import b64encode
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from threading import Barrier
from types import SimpleNamespace
from zipfile import ZipFile, ZipInfo

from botocore.exceptions import ClientError, ConnectionClosedError
import pytest

from malweave.data import rands_raw_import as importer
from malweave.data.dataset_specs import DATASET_SPECS
from malweave.data.rands import BENIGN_HEADER, RANSOMWARE_ACTUAL_HEADER
from malweave.data.storage_io import DataError


class MemoryS3:
    def __init__(self):
        self.objects = {}

    @staticmethod
    def error(code, operation):
        return ClientError({"Error": {"Code": code, "Message": "synthetic"}}, operation)

    def head_object(self, *, Key, **kwargs):
        if Key not in self.objects:
            raise self.error("404", "HeadObject")
        data = self.objects[Key]
        return {
            "ContentLength": len(data),
            "ChecksumSHA256": b64encode(sha256(data).digest()).decode(),
            "ETag": f'"{sha256(data).hexdigest()}"',
        }

    def get_object(self, *, Key, **kwargs):
        head = self.head_object(Key=Key)
        return {**head, "Body": BytesIO(self.objects[Key])}

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        return self

    def paginate(self, *, Prefix, **kwargs):
        yield {
            "Contents": [
                {"Key": key, "Size": len(data), "ETag": self.head_object(Key=key)["ETag"]}
                for key, data in self.objects.items()
                if key.startswith(Prefix)
            ]
        }

    def put_object(self, *, Key, Body, ContentLength, ChecksumSHA256, IfNoneMatch, **kwargs):
        assert IfNoneMatch == "*"
        if Key in self.objects:
            raise self.error("PreconditionFailed", "PutObject")
        data = Body if isinstance(Body, bytes) else Body.read()
        assert len(data) == ContentLength
        assert b64encode(sha256(data).digest()).decode() == ChecksumSHA256
        self.objects[Key] = data
        return self.head_object(Key=Key)


@pytest.fixture
def study(monkeypatch):
    payloads = (b"MZ synthetic benign test", b"MZ synthetic ransomware test")
    hashes = [sha256(bytecode).hexdigest() for bytecode in payloads]
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        for content, source in zip(payloads, hashes):
            archive.writestr(f"dataset/{source[:2]}/{source}", content)
        first = (hashes[0], "sha1", "md5", len(payloads[0]), "exe", "I386", "0", 1, 2023, "x")
        second = (
            hashes[1],
            "sha1",
            "md5",
            len(payloads[1]),
            "exe",
            "I386",
            "0",
            1,
            "X",
            2025,
            "x",
        )
        for filename, fields, row in (
            ("Benign.csv", BENIGN_HEADER, first),
            ("Ransomware.csv", RANSOMWARE_ACTUAL_HEADER, second),
        ):
            contents = ",".join(fields) + "\n" + ",".join(map(str, row)) + "\n"
            archive.writestr(filename, contents)
    cfg = SimpleNamespace(
        snapshot="synthetic",
        expected=SimpleNamespace(
            files=2,
            shards=len({source[:2] for source in hashes}),
            labels={"benign": 1, "ransomware": 1},
        ),
        benign_csv="Benign.csv",
        ransomware_csv="Ransomware.csv",
    )

    @contextmanager
    def archive(_path=None):
        with ZipFile(BytesIO(stream.getvalue())) as zip_file:
            yield zip_file, SimpleNamespace(requests=0, received=0)

    s3 = MemoryS3()
    monkeypatch.setattr(importer, "_archive", archive)
    monkeypatch.setattr(importer, "load_rands_dataset_config", lambda _: cfg)
    monkeypatch.setattr(importer, "_client", lambda _, **kwargs: s3)
    monkeypatch.setattr(
        importer, "_destination", lambda _: {"Bucket": "synthetic", "ExpectedBucketOwner": "1"}
    )
    monkeypatch.setenv("MALWEAVE_RANDS_ZIP_PASSWORD", "synthetic")
    monkeypatch.setitem(DATASET_SPECS, "rands", replace(DATASET_SPECS["rands"], raw_sources=2))
    return s3, hashes


def test_full_local_resume_does_not_read_existing_members(study, tmp_path, monkeypatch):
    s3, hashes = study
    assert importer.plan_import(tmp_path, 2)["labels"] == {"benign": 1, "ransomware": 1}
    assert importer.run_import_part(tmp_path, 1, limit=1)["newly_uploaded"] == 1
    assert importer.run_import_part(tmp_path, 2)["newly_uploaded"] == 1

    # A fresh local job can recover any previously uploaded objects.
    (tmp_path / "part-01/state.sqlite3").unlink()

    def unexpected_read(*args):
        pytest.fail("A verified object must not reread RAW bytes from Drive.")

    monkeypatch.setattr(importer, "_copy_member", unexpected_read)
    resumed = importer.run_import_all(tmp_path)
    assert resumed["verified"] == 2
    assert sum(part["newly_uploaded"] for part in resumed["parts"]) == 0
    result = importer.finalize_import(tmp_path)
    assert result["sources"] == 2
    assert importer.finalize_import(tmp_path) == result
    receipt = json.loads(s3.objects["dataset.json"])
    assert receipt["phase"] == "raw-verified" and receipt["raw_sources"] == 2
    assert receipt["digests"] == {
        key: sha256(s3.objects[key]).hexdigest()
        for key in ("inventory.csv", "metadata/Benign.csv", "metadata/Ransomware.csv")
    }
    with pytest.raises(DataError, match="already has a publication receipt"):
        importer.run_import_part(tmp_path, 1)
    for source in hashes:
        assert f"representations/raw/{source[:2]}/{source}" in s3.objects
    assert "metadata/Benign.csv" in s3.objects
    assert "metadata/Ransomware.csv" in s3.objects
    assert (tmp_path / "inventory.csv").read_bytes() == s3.objects["inventory.csv"]


def test_corrupt_existing_object_does_not_overwrite_or_publish(study, tmp_path):
    s3, hashes = study
    importer.plan_import(tmp_path, 2)
    importer.run_import_part(tmp_path, 1)
    key = f"representations/raw/{hashes[0][:2]}/{hashes[0]}"
    s3.objects[key] = b"corrupt synthetic input"
    with pytest.raises(DataError, match="existing S3 object differs"):
        importer.run_import_part(tmp_path, 1)
    assert "inventory.csv" not in s3.objects
    assert s3.objects[key] == b"corrupt synthetic input"


def test_split_has_exact_coverage_even_for_highly_skewed_archive():
    entries = [ZipInfo(str(index)) for index in range(10)]
    for index, item in enumerate(entries):
        item.compress_size = 100_000 if index == 2 else 1
    parts = importer._parts(entries, 8)
    indices = [i for part in parts for i in range(part["start"], part["stop"])]
    assert indices == list(range(10))
    assert all(part["sources"] >= 1 for part in parts)


def test_ranged_reader_rejects_full_response_without_consuming_it(monkeypatch):
    class Response:
        status = 200

        def __init__(self):
            self.headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self, size):
            pytest.fail("The importer must close an unsolicited full response.")

    monkeypatch.setattr(importer, "urlopen", lambda *args, **kwargs: Response())
    with importer.ArchiveReader() as reader, pytest.raises(DataError, match="requested ZIP range"):
        reader.read(4)


def test_local_archive_reads_from_disk(monkeypatch, tmp_path):
    path = tmp_path / "synthetic.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("sample", b"synthetic file")
    monkeypatch.setattr(importer, "ARCHIVE_SIZE", path.stat().st_size)
    with importer._archive(path) as (archive, reader):
        assert reader is None
        assert archive.read("sample") == b"synthetic file"


def test_full_local_import_retries_unavailable_drive_range(study, tmp_path, monkeypatch):
    importer.plan_import(tmp_path, 2)
    open_archive = importer._archive
    delays = []

    @contextmanager
    def temporary_error(path=None):
        if not delays:
            raise importer.DriveRangeError("synthetic unavailable range")
        with open_archive(path) as opened:
            yield opened

    monkeypatch.setattr(importer, "_archive", temporary_error)
    monkeypatch.setattr(importer, "sleep", delays.append)
    assert importer.run_import_all(tmp_path)["verified"] == 2
    assert delays == [60]


def test_upload_overlaps_s3_workers_without_exceeding_limit(study, tmp_path, monkeypatch):
    s3, _ = study
    importer.plan_import(tmp_path, 1)
    original_put = s3.put_object
    overlap = Barrier(2, timeout=4)

    def concurrent_put(**kwargs):
        overlap.wait()
        return original_put(**kwargs)

    monkeypatch.setattr(s3, "put_object", concurrent_put)
    result = importer.run_import_part(tmp_path, 1, workers=16, limit=2)
    assert result["workers"] == 16
    assert result["newly_uploaded"] == 2
    assert result["pending"] == 0


def test_local_parallel_extraction_reuses_verified_s3_objects(study, tmp_path):
    importer.plan_import(tmp_path, 2)
    archive_path = tmp_path / "synthetic.zip"
    with importer._archive() as (archive, _):
        archive_path.write_bytes(archive.fp.getvalue())
    first = importer.run_import_all(
        tmp_path, archive_path=archive_path, workers=4, extract_workers=2
    )
    assert first["verified"] == 2
    assert sum(part["newly_uploaded"] for part in first["parts"]) == 2
    second = importer.run_import_all(
        tmp_path, archive_path=archive_path, workers=4, extract_workers=2
    )
    assert second["verified"] == 2
    assert sum(part["newly_uploaded"] for part in second["parts"]) == 0


def test_full_import_retries_closed_s3_connection(study, tmp_path, monkeypatch):
    importer.plan_import(tmp_path, 2)
    run = importer._run_parts
    delays = []

    def temporarily_closed(*args, **kwargs):
        if not delays:
            cause = ConnectionClosedError(endpoint_url="https://example.invalid")
            raise DataError("synthetic connection failure") from cause
        return run(*args, **kwargs)

    monkeypatch.setattr(importer, "_run_parts", temporarily_closed)
    monkeypatch.setattr(importer, "sleep", delays.append)
    assert importer.run_import_all(tmp_path)["verified"] == 2
    assert delays == [60]
