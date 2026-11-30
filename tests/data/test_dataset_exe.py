"""Exercise the shared dataset extraction path with synthetic PE data."""

import base64
from contextlib import redirect_stdout
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import sqlite3
import sys
import threading

from botocore.exceptions import ClientError
import pytest

from malweave import cli
from malweave.data import dataset_exe, dataset_storage, exe_extraction
from malweave.data.dataset_specs import DATASET_SPECS, AuditLabels, DatasetSpec
from malweave.data.exe_extraction import (
    RawSource,
    download_verified_raw,
    initialize_exe_state,
    run_extraction,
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


def _canonical_release(dataset, payloads, tmp_path, monkeypatch):
    client = CanonicalBucket()
    table = io.StringIO(newline="")
    writer = csv.writer(table)
    writer.writerow(("sha256", "s3_key", "size", "etag"))
    for content in payloads:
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
                "raw_sources": len(payloads),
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
    return client, sha256(data).hexdigest()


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
    first = _synthetic_pe([(b".code", 0x400, 0x20, IMAGE_SCN_CNT_CODE)])
    second = bytearray(first)
    second[0x200] = 1
    client, _ = _canonical_release(
        dataset, [first, bytes(second), b"synthetic invalid PE"], tmp_path, monkeypatch
    )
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


def test_exe_resume_retries_legacy_checkpoint_with_larger_lief_limit(tmp_path, monkeypatch):
    first = _synthetic_pe([(b".code", 0x400, 0x20, IMAGE_SCN_CNT_CODE)])
    second = bytearray(first)
    second[0x200] = 1
    client, _ = _canonical_release("assemblage", [first, bytes(second)], tmp_path, monkeypatch)
    job = tmp_path / "assemblage-exe"
    run = ["data", "dataset-exe", "--dataset", "assemblage", "--job-dir", str(job)]
    assert cli.main([*run, "--limit", "1"]) == 0
    with sqlite3.connect(job / "state.sqlite3") as db:
        completed, evidence = db.execute(
            "SELECT sha256,audit FROM source WHERE status='success'"
        ).fetchone()
        db.execute(
            "UPDATE settings SET value=? WHERE key='extractor'",
            (dataset_exe._extractor_identity(legacy=True),),
        )
        db.execute("UPDATE source SET status='error' WHERE status='pending'")
    assert cli.main([*run, "--resume", "--lief-memory-mib", "2048"]) == 0
    with sqlite3.connect(job / "state.sqlite3") as db:
        succeeded = dict(db.execute("SELECT sha256,audit FROM source WHERE status='success'"))
    assert succeeded.pop(completed) == evidence
    (retried,) = succeeded.values()
    assert json.loads(gzip.decompress(retried))["lief_memory_mib"] == 2048
    assert EXE_MANIFEST in client.objects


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
                run_extraction(client, "bucket", "owner", [source], db, tmp_path, workers=1) == 1
            )
        assert db.execute("SELECT status FROM source").fetchone() == ("error",)
        if failure == "raw_hash":
            client.add(source.s3_key, data)
        else:
            assert (tmp_path / "staging" / source.sha256 / "raw").read_bytes() == data
            monkeypatch.setattr(
                client, "get_object", lambda **kwargs: pytest.fail("duplicate RAW transfer")
            )
        assert run_extraction(client, "bucket", "owner", [source], db, tmp_path, workers=1) == 0
        assert db.execute("SELECT status FROM source").fetchone() == ("success",)
        assert not (tmp_path / "staging" / source.sha256).exists()


@pytest.mark.parametrize("legacy", [False, True])
def test_kaggle_exe_parts_resume_merge_and_publish(tmp_path, monkeypatch, legacy):
    pe = _synthetic_pe([(b".code", 0x400, 0x20, IMAGE_SCN_CNT_CODE)])
    payloads = [pe[:0x200] + bytes([i]) + pe[0x201:] for i in range(7)]
    client, inventory_hash = _canonical_release("vera", payloads, tmp_path, monkeypatch)
    runner = Path(__file__).resolve().parents[2] / "scripts/run-dataset-audit-kaggle.py"
    main = runpy.run_path(str(runner))["main"]

    def run_cli(job, log, options, budget, workflow):
        command = main.__globals__["audit_cli"]("run", job, *options, workflow=workflow)
        with log.open("w", encoding="utf-8") as output, redirect_stdout(output):
            return cli.main(command[3:]), False

    monkeypatch.setitem(main.__globals__, "run_cli", run_cli)

    def launch(part, job, output, *options):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                str(runner),
                "full",
                "--workflow",
                "dataset-exe",
                "--dataset",
                "vera",
                "--job",
                str(job),
                "--output",
                str(output),
                "--part",
                str(part),
                "--parts",
                "5",
                "--inventory-sha256",
                inventory_hash,
                "--workers",
                "2",
                *options,
            ],
        )
        assert main() == 0
        return json.loads((output / "summary.json").read_bytes())

    job = tmp_path / "pilot" / "vera-exe-part-01"
    checkpoint = tmp_path / "saved-pilot" / job.name
    assert launch(1, job, checkpoint, "--limit", "1")["pending"] == 1
    assert EXE_MANIFEST not in client.objects
    jobs = []
    for part in range(1, 6):
        name = f"vera-exe-part-{part:02}"
        job = tmp_path / "session" / name
        output = tmp_path / "downloaded" / name
        restore = ["--restore", str(checkpoint / "state.sqlite3")] if part == 1 else []
        summary = launch(part, job, output, *restore)
        assert summary["sources"] == (2 if part <= 2 else 1)
        assert summary["pending"] == summary["errors"] == 0
        if legacy:
            with sqlite3.connect(output / "state.sqlite3") as db:
                db.execute(
                    "UPDATE settings SET value=? WHERE key='extractor'",
                    (dataset_exe._extractor_identity(legacy=True),),
                )
        jobs.extend(["--job-dir", str(output)])

    assert EXE_MANIFEST not in client.objects
    release = tmp_path / "combined"
    merge = [
        "data",
        "dataset-storage",
        "exe-manifest",
        "--dataset",
        "vera",
        "--output-dir",
        str(release),
    ]
    assert cli.main([*merge, *jobs[:-2], "--publish"]) == 2
    incomplete = ["--job-dir", str(checkpoint), *jobs[2:]]
    assert cli.main([*merge, *incomplete, "--publish"]) == 2
    assert EXE_MANIFEST not in client.objects
    assert cli.main([*merge, *jobs]) == 0
    assert EXE_MANIFEST not in client.objects
    manifest = (release / "manifest.csv").read_bytes()
    rows = list(csv.DictReader(manifest.decode().splitlines()))
    assert [row["source_sha256"] for row in rows] == sorted(
        sha256(content).hexdigest() for content in payloads
    )
    assert len({row["exe_key"] for row in rows}) == 1
    assert cli.main([*merge, *jobs, "--publish"]) == 0
    assert client.objects[EXE_MANIFEST][0] == manifest
    receipt = json.loads(client.objects[DATASET_RECEIPT][0])
    assert receipt["digests"][EXE_MANIFEST] == sha256(manifest).hexdigest()
    assert all(
        f"audit/jobs/vera-exe-part-{i:02}/state.sqlite3" in client.objects for i in range(1, 6)
    )
    assert cli.main([*merge, *jobs, "--publish"]) == 0


def test_extraction_refills_a_worker_while_first_source_is_running(tmp_path, monkeypatch):
    sources = [RawSource(f"{i:064x}", f"source-{i}", 1) for i in range(3)]
    third_started = threading.Event()

    def extract(client, bucket, owner, source, scratch, *, lief_memory_mib):
        (scratch / "staging" / source.sha256).mkdir(parents=True)
        if source == sources[0] and not third_started.wait(5):
            raise TimeoutError("An idle worker never received the third source.")
        if source == sources[2]:
            third_started.set()
        return {
            "status": "not_pe",
            "exe_key": None,
            "exe_sha256": None,
            "exe_bytes": 0,
            "audit": b"evidence",
            "seconds": 0,
        }

    monkeypatch.setattr(exe_extraction, "extract_source_exe", extract)
    with sqlite3.connect(tmp_path / "state.sqlite3") as db:
        initialize_exe_state(db, sources, {})
        assert run_extraction(None, "bucket", "owner", sources, db, tmp_path, workers=2) == 0
        assert db.execute("SELECT COUNT(*) FROM source WHERE status='not_pe'").fetchone() == (3,)
