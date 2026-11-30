"""Exercise the shared dataset extraction path with synthetic PE data."""

import base64
import csv
from hashlib import sha256
import io
import json
import sqlite3
import threading

from botocore.exceptions import ClientError
import pytest

from malweave import cli
from malweave.data import dataset_exe, dataset_storage
from malweave.data.dataset_specs import DATASET_SPECS, AuditLabels, DatasetSpec
from malweave.data.exe_extraction import (
    RawSource,
    download_verified_raw,
    initialize_exe_state,
    run_extraction_batch,
)
from malweave.data.pe_sections import IMAGE_SCN_CNT_CODE
from malweave.data.s3_layout import (
    DATASET_RECEIPT,
    EXE_MANIFEST,
    INVENTORY,
    RAW_PREFIX,
    sharded_key,
)
from tests.data.test_pe_sections import _synthetic_pe


class FakeS3:
    def __init__(self):
        self.objects = {}
        self.lock = threading.Lock()

    def add(self, key, content):
        self.objects[key] = (content, {"sha256": sha256(content).hexdigest()})

    def head_object(self, **kwargs):
        if kwargs["Key"] not in self.objects:
            raise ClientError({"Error": {"Code": "404"}}, "HeadObject")
        content, metadata = self.objects[kwargs["Key"]]
        return {"ContentLength": len(content), "Metadata": metadata, "ETag": '"etag"'}

    def get_object(self, **kwargs):
        class Body(io.BytesIO):
            def iter_chunks(self, chunk_size):
                while chunk := self.read(chunk_size):
                    yield chunk

        return {"Body": Body(self.objects[kwargs["Key"]][0])}

    def head_bucket(self, **kwargs):
        return {}

    def put_object(self, **kwargs):
        with self.lock:
            key = kwargs["Key"]
            if kwargs.get("IfNoneMatch") and key in self.objects:
                raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject")
            body = kwargs["Body"]
            content = body if isinstance(body, bytes) else body.read()
            self.objects[key] = (content, kwargs.get("Metadata", {}))

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        return self

    def paginate(self, **kwargs):
        yield {
            "Contents": [
                {"Key": key, "Size": len(content)}
                for key, (content, _) in self.objects.items()
                if key.startswith(kwargs["Prefix"])
            ]
        }


class CanonicalBucket(FakeS3):
    def head_object(self, **kwargs):
        head = super().head_object(**kwargs)
        data, _ = self.objects[kwargs["Key"]]
        head["ETag"] = f'"{sha256(data).hexdigest()}"'
        head["ChecksumSHA256"] = base64.b64encode(sha256(data).digest()).decode()
        return head

    def get_object(self, **kwargs):
        head = self.head_object(**kwargs)
        if kwargs.get("IfMatch", head["ETag"]) != head["ETag"]:
            raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "GetObject")
        return {**super().get_object(**kwargs), **head}

    def put_object(self, **kwargs):
        match = kwargs.get("IfMatch")
        if match and match != self.head_object(Key=kwargs["Key"])["ETag"]:
            raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject")
        super().put_object(**kwargs)


@pytest.mark.parametrize("dataset", ["rands", "vera", "rawmal", "assemblage", "example"])
def test_shared_exe_cli_resume_and_publish(dataset, tmp_path, monkeypatch):
    if dataset == "example":
        monkeypatch.setitem(
            DATASET_SPECS,
            dataset,
            DatasetSpec(
                "example",
                3,
                artifacts=(("example-labels", "metadata/example-labels.csv"),),
                audit_labels=AuditLabels("example-labels", "label", frozenset({"sample"})),
            ),
        )
    client = CanonicalBucket()
    first = _synthetic_pe([(b".code", 0x400, 0x20, IMAGE_SCN_CNT_CODE)])
    second = bytearray(first)
    second[0x200] = 1
    table = io.StringIO(newline="")
    writer = csv.writer(table)
    writer.writerow(("sha256", "s3_key", "size", "etag"))
    for content in (first, bytes(second), b"synthetic invalid PE"):
        digest = sha256(content).hexdigest()
        key = sharded_key(RAW_PREFIX, digest)
        client.add(key, content)
        writer.writerow((digest, key, len(content), client.head_object(Key=key)["ETag"]))
    data = table.getvalue().encode()
    client.add(INVENTORY, data)
    client.add(
        DATASET_RECEIPT,
        json.dumps(
            {
                "dataset": dataset,
                "phase": "raw-verified",
                "raw_sources": 3,
                "digests": {INVENTORY: sha256(data).hexdigest()},
                "audit_evidence": {},
            }
        ).encode(),
    )
    monkeypatch.setenv("MALWEAVE_S3_ACCOUNT_ID", "123456789012")
    monkeypatch.setattr(dataset_exe, "_client", lambda *args, **kwargs: client)
    monkeypatch.setattr(dataset_storage, "_client", lambda *args, **kwargs: client)
    monkeypatch.setattr(dataset_storage, "dataset_input_dir", lambda name: tmp_path / name)
    monkeypatch.setattr(dataset_exe, "SCRATCH_RESERVE", 0)
    job = tmp_path / f"{dataset}-exe"
    run = ["data", "dataset-exe", "--dataset", dataset, "--job-dir", str(job), "--workers", "2"]
    assert cli.main([*run, "--limit", "1"]) == 0
    assert EXE_MANIFEST not in client.objects
    assert (tmp_path / dataset / INVENTORY).is_file()
    assert not (job / "inputs").exists()
    assert cli.main(run) == 2
    assert cli.main([*run, "--resume"]) == 0
    manifest = client.objects[EXE_MANIFEST][0]
    rows = list(csv.DictReader(manifest.decode().splitlines()))
    assert len(rows) == 3 and tuple(rows[0]) == dataset_exe.MANIFEST_FIELDS
    assert sorted(row["status"] for row in rows) == ["not_pe", "success", "success"]
    assert len({row["exe_sha256"] for row in rows if row["status"] == "success"}) == 1
    assert f"audit/jobs/{job.name}/state.sqlite3" in client.objects
    artifacts = dataset_storage.fetch_dataset(
        dataset, tmp_path / "download", artifacts=("exe-manifest",)
    )
    assert artifacts["exe-manifest"].read_bytes() == manifest
    assert cli.main([*run, "--resume"]) == 0


def test_pinned_raw_stream_needs_one_get_and_reuses_the_verified_file(tmp_path):
    data = b"A" * (2 * 1024**2 + 5)
    etag = '"pinned"'
    requests = []

    class ChunkedBody(io.BytesIO):
        def read(self, size):
            assert 0 < size <= 1024**2
            return super().read(size)

    class S3:
        def get_object(self, **kwargs):
            assert kwargs["IfMatch"] == etag
            requests.append(kwargs["Key"])
            return {"Body": ChunkedBody(data), "ETag": etag, "ContentLength": len(data)}

    digest = sha256(data).hexdigest()
    source = RawSource(digest, sharded_key(RAW_PREFIX, digest), len(data), etag=etag)
    target = tmp_path / "raw"
    download_verified_raw(S3(), "bucket", "owner", source, target)
    assert target.read_bytes() == data
    download_verified_raw(S3(), "bucket", "owner", source, target)
    assert requests == [source.s3_key]


@pytest.mark.parametrize("failure", ["raw_hash", "exe_upload"])
def test_extraction_retries_an_uncommitted_outcome(tmp_path, monkeypatch, failure):
    data = _synthetic_pe([(b".code", 0x400, 0x20, IMAGE_SCN_CNT_CODE)])
    digest = sha256(data).hexdigest()
    source = RawSource(digest, sharded_key(RAW_PREFIX, digest), len(data))
    client = FakeS3()
    client.add(source.s3_key, data)
    with sqlite3.connect(tmp_path / "state.sqlite3") as db:
        initialize_exe_state(db, [source], {})
        with monkeypatch.context() as failure_context:
            if failure == "raw_hash":
                client.add(source.s3_key, data[:-1] + bytes([data[-1] ^ 1]))
            else:

                def failed_upload(**kwargs):
                    raise OSError("offline")

                failure_context.setattr(client, "put_object", failed_upload)
            assert (
                run_extraction_batch(client, "bucket", "owner", [source], db, tmp_path, workers=1)
                == 1
            )
        assert db.execute("SELECT status FROM source").fetchone() == ("error",)
        if failure == "raw_hash":
            client.add(source.s3_key, data)
        else:
            assert (tmp_path / "staging" / source.sha256 / "raw").read_bytes() == data
            monkeypatch.setattr(
                client, "get_object", lambda **kwargs: pytest.fail("duplicate RAW transfer")
            )
        assert (
            run_extraction_batch(client, "bucket", "owner", [source], db, tmp_path, workers=1) == 0
        )
        assert db.execute("SELECT status FROM source").fetchone() == ("success",)
        assert not (tmp_path / "staging" / source.sha256).exists()
