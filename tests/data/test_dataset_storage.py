"""Verify and replay the published layout using synthetic objects and audit jobs."""

import base64
import csv
import gzip
from hashlib import sha256
import json
import sqlite3

from botocore.exceptions import ClientError
import pytest

from malweave import cli
from malweave.data import dataset_audit, dataset_storage
from malweave.data.s3_layout import INVENTORY, RAW_PREFIX, RAWMAL_LABELS, sharded_key
from malweave.data.storage_io import DataError
from tests.data.test_dataset_audit import FakeS3, _pe_bytes


class PublishedBucket(FakeS3):
    def __init__(self, dataset, payload, *other_payloads):
        sources = {
            sharded_key(RAW_PREFIX, sha256(content).hexdigest()): content
            for content in (payload, *other_payloads)
        }
        self.raw_key = next(iter(sources))
        rows = ["sha256,s3_key,size,etag"]
        rows.extend(
            f'{key.rsplit("/", 1)[-1]},{key},{len(content)},"""etag-{index}"""'
            for index, (key, content) in enumerate(sources.items())
        )
        inventory = ("\n".join(rows) + "\n").encode()
        objects = {**sources, **dict.fromkeys(dataset_storage.CORE, b"synthetic\n")}
        objects[INVENTORY] = inventory
        if dataset == "rawmal":
            objects[RAWMAL_LABELS] = b"synthetic labels"
        hashes = {key: sha256(objects[key]).hexdigest() for key in dataset_storage.CORE}
        objects["dataset.json"] = json.dumps(
            {"dataset": dataset, "phase": "verified", "digests": hashes, "audit_evidence": {}}
        ).encode()
        super().__init__(objects)
        self.writes = []

    def head_object(self, *, Key, ExpectedBucketOwner, ChecksumMode, **_):
        assert ExpectedBucketOwner == "123456789012" and ChecksumMode == "ENABLED"
        contents = self.objects[Key]
        return {
            "ContentLength": len(contents),
            "ChecksumSHA256": base64.b64encode(sha256(contents).digest()).decode(),
        }

    def put_object(
        self,
        *,
        Key,
        Body,
        ChecksumSHA256,
        ExpectedBucketOwner,
        IfNoneMatch=None,
        IfMatch=None,
        **_,
    ):
        assert ExpectedBucketOwner == "123456789012"
        assert (IfNoneMatch == "*") != (IfMatch is not None)
        if (IfNoneMatch and Key in self.objects) or (IfMatch and IfMatch != self.etags[Key]):
            raise ClientError({"Error": {"Code": "PreconditionFailed"}}, "PutObject")
        content = Body if isinstance(Body, bytes) else Body.read()
        assert ChecksumSHA256 == base64.b64encode(sha256(content).digest()).decode()
        self.writes.append(Key)
        self.objects[Key] = content
        self.etags[Key] = f'"{sha256(content).hexdigest()}"'


@pytest.fixture
def bucket(monkeypatch):
    client = PublishedBucket("vera", _pe_bytes())
    monkeypatch.setattr(dataset_storage, "_client", lambda profile: client)
    monkeypatch.setattr(dataset_audit, "_s3_client", lambda profile: client)
    return client


def test_cli_fetch_run_export_publish_and_resume_on_another_path(bucket, tmp_path, capsys):
    inputs = tmp_path / "inputs"
    assert (
        cli.main(
            ["data", "dataset-storage", "fetch", "--dataset", "vera", "--output-dir", str(inputs)]
        )
        == 0
    )
    inventory = inputs / "inventory.csv"
    assert inventory.read_bytes() == bucket.objects["inventory.csv"]
    assert (inputs / "dataset.json").is_file()

    sample = bucket.raw_key.rsplit("/", 1)[-1]
    first, second = tmp_path / "selection.txt", tmp_path / "restored-selection.txt"
    first.write_text(sample + "\n")
    second.write_text(first.read_text())
    job = tmp_path / "vera-native-review"
    run = [
        "data",
        "dataset-audit",
        "run",
        "--dataset",
        "vera",
        "--job-dir",
        str(job),
        "--workers",
        "1",
        "--inventory",
        str(inventory),
        "--sha-list",
    ]
    assert cli.main([*run, str(first)]) == 0
    assert cli.main([*run, str(second)]) == 0
    assert cli.main(["data", "dataset-audit", "export", "--job-dir", str(job)]) == 0
    assert (job / "native-dotnet.csv").is_file()

    path = "audit/jobs/vera-native-review/state.sqlite3"
    publish = [
        "data",
        "dataset-storage",
        "publish-audit",
        "--dataset",
        "vera",
        "--job-dir",
        str(job),
    ]
    capsys.readouterr()
    assert cli.main(publish) == 0
    assert json.loads(capsys.readouterr().out)["key"] == path
    assert cli.main(publish) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "already_published"
    assert bucket.writes == [path]

    bucket.objects[path] = b"someone else's evidence"
    assert cli.main(publish) == 2
    assert bucket.objects[path] == b"someone else's evidence"


def test_artifact_download_is_bound_to_receipt_and_preserves_existing_file(bucket, tmp_path):
    inventory = dataset_storage.fetch_dataset("vera", tmp_path)["inventory"]
    before = inventory.read_bytes()
    _, manifest, packing, native = dataset_storage.CORE
    paths = dataset_storage.fetch_dataset(
        "vera", tmp_path, artifacts=("exe-manifest", "packing", "native-dotnet")
    )
    assert [p.relative_to(tmp_path).as_posix() for p in paths.values()] == [
        manifest,
        packing,
        native,
    ]
    receipt = json.loads(bucket.objects["dataset.json"])
    receipt["digests"]["inventory.csv"] = sha256(b"new expected content").hexdigest()
    bucket.objects["dataset.json"] = json.dumps(receipt).encode()
    bucket.objects["inventory.csv"] = b"corrupt content"
    with pytest.raises(DataError, match="checksum mismatch"):
        dataset_storage.fetch_dataset("vera", tmp_path)
    assert inventory.read_bytes() == before
    with pytest.raises(DataError, match="differs from the published release"):
        dataset_audit.run_dataset_audit(tmp_path / "blocked", "vera", inventory=inventory)
    with pytest.raises(DataError, match="checksum mismatch"):
        dataset_storage.verify_dataset("vera")


def test_raw_release_stages_the_inventory_and_reports_unpublished_artifacts(bucket, tmp_path):
    inventory = bucket.objects[INVENTORY]
    bucket.objects["dataset.json"] = json.dumps(
        {
            "dataset": "vera",
            "phase": "raw-verified",
            "raw_sources": 1,
            "digests": {INVENTORY: sha256(inventory).hexdigest()},
            "audit_evidence": {},
        }
    ).encode()
    for key in dataset_storage.CORE[1:]:
        del bucket.objects[key]
    assert dataset_storage.verify_dataset("vera") == {
        "dataset": "vera",
        "phase": "raw-verified",
        "checked_artifacts": 1,
    }
    path = dataset_storage.fetch_dataset("vera", tmp_path)["inventory"]
    dataset_storage.require_published_inventory("vera", path)
    with pytest.raises(DataError, match="not published in this RAW release"):
        dataset_storage.fetch_dataset("vera", tmp_path, artifacts=("packing",))


def test_rawmal_labels_use_the_shared_key(monkeypatch, tmp_path):
    client = PublishedBucket("rawmal", _pe_bytes())
    monkeypatch.setattr(dataset_storage, "_client", lambda profile: client)
    result = dataset_storage.fetch_dataset("rawmal", tmp_path, artifacts=("rawmal-labels",))
    label_path = result["rawmal-labels"]
    assert label_path.relative_to(tmp_path).as_posix() == RAWMAL_LABELS
    assert label_path.read_bytes() == client.objects[RAWMAL_LABELS]
    with pytest.raises(DataError, match="not registered for rands"):
        dataset_storage.fetch_dataset("rands", tmp_path, artifacts=("rawmal-labels",))


def test_packing_publication_requires_verified_source_and_version(bucket, tmp_path):
    from malweave.data.dataset_die import SCHEMA
    from malweave.data.pe_assessment import DIEC_MODES

    source = bucket.raw_key.rsplit("/", 1)[-1]
    job = tmp_path / "vera-die-review"
    job.mkdir()
    with sqlite3.connect(job / "state.sqlite3") as db:
        db.executescript(SCHEMA)

        def set_contract(version, timeout=120):
            contract = {
                "dataset": "vera",
                "method": "dataset-die",
                "die_version": version,
                "timeout_per_mode_seconds": timeout,
            }
            db.execute(
                "INSERT OR REPLACE INTO job VALUES ('contract', ?)", (json.dumps(contract),)
            )

        set_contract("3.21")
        db.execute(
            "INSERT INTO source VALUES (?, ?, ?, ?, ?, ?)",
            (
                source,
                "active",
                bucket.raw_key,
                len(bucket.objects[bucket.raw_key]),
                '"etag-0"',
                "{}",
            ),
        )
        db.execute(
            "INSERT INTO result VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                source,
                "tool_error",
                "unknown",
                0,
                1,
                b"evidence",
                "fixture",
            ),
        )
        db.execute(
            "INSERT INTO job VALUES ('release',?)",
            (json.dumps({"passed": True, "inventory_sources": 1}),),
        )
        evidence = gzip.compress(
            json.dumps(
                {
                    "source_sha256": source,
                    "input_sha256": source,
                    "source_hash_status": "verified",
                    "packing": {
                        "modes": dict.fromkeys(DIEC_MODES, "timeout"),
                        "reports": {mode: {"status": "timeout"} for mode in DIEC_MODES},
                    },
                }
            ).encode(),
            mtime=0,
        )
        db.execute(
            "UPDATE result SET evidence_gzip=?,evidence_sha256=?",
            (evidence, sha256(evidence).hexdigest()),
        )
        db.commit()
        with pytest.raises(DataError, match=r"DiE 4\.0\.0"):
            dataset_storage.publish_audit_job("vera", job)
        set_contract("4.0.0", timeout=90)
        db.commit()
        with pytest.raises(DataError, match="120 seconds per DiE mode"):
            dataset_storage.publish_audit_job("vera", job)
        set_contract("4.0.0")
        db.execute("UPDATE source SET etag = 'old'")
        db.commit()
        with pytest.raises(DataError, match="differ from"):
            dataset_storage.publish_audit_job("vera", job)
        db.execute("UPDATE source SET etag = ?", ('"etag-0"',))
        db.execute("UPDATE result SET status = 'download_error'")
        db.commit()
        with pytest.raises(DataError, match="resolve source identity or download"):
            dataset_storage.publish_audit_job("vera", job)
        db.execute("UPDATE result SET status = 'tool_error', evidence_sha256='bad'")
        db.commit()
        with pytest.raises(DataError, match="evidence checksum mismatch"):
            dataset_storage.publish_audit_job("vera", job)
        db.execute("UPDATE result SET evidence_sha256=?", (sha256(evidence).hexdigest(),))
        db.commit()
        assert dataset_storage.publish_audit_job("vera", job)["key"] == (
            "audit/jobs/vera-die-review/state.sqlite3"
        )


@pytest.mark.parametrize("method,columns", [("packing", 11), ("native-dotnet", 12)])
def test_reviewed_audit_table_requires_full_disjoint_jobs_and_can_publish(
    tmp_path, monkeypatch, capsys, method, columns
):
    from malweave.data import audit_release
    from malweave.data.dataset_die import SCHEMA
    from malweave.data.pe_assessment import DIEC_MODES

    bucket = PublishedBucket("vera", _pe_bytes() + b"1", _pe_bytes() + b"2")
    checksum = sha256(bucket.objects[INVENTORY]).hexdigest()
    bucket.objects["dataset.json"] = json.dumps(
        {
            "dataset": "vera",
            "phase": "raw-verified",
            "raw_sources": 2,
            "digests": {INVENTORY: checksum},
            "audit_evidence": {},
        }
    ).encode()
    for key in dataset_storage.CORE[1:]:
        del bucket.objects[key]
    monkeypatch.setattr(audit_release, "_client", lambda profile: bucket)
    monkeypatch.setattr(dataset_storage, "_client", lambda profile: bucket)
    monkeypatch.setattr(dataset_audit, "_s3_client", lambda profile: bucket)
    inventory = dataset_storage.fetch_dataset("vera", tmp_path / "inputs")["inventory"]
    with inventory.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    jobs = []
    for index, row in enumerate(rows, start=1):
        job = tmp_path / f"part-{index}"
        jobs.append(job)
        source = row["sha256"]
        if method == "native-dotnet":
            selection = tmp_path / f"selection-{index}.txt"
            selection.write_text(source + "\n")
            dataset_audit.run_dataset_audit(
                job, "vera", inventory=inventory, sha_list=str(selection)
            )
        else:
            job.mkdir()
            with sqlite3.connect(job / "state.sqlite3") as db:
                db.executescript(SCHEMA)
                contract = {
                    "dataset": "vera",
                    "method": "dataset-die",
                    "die_version": "4.0.0",
                    "inventory_sha256": source,
                    "timeout_per_mode_seconds": 120,
                }
                db.executemany(
                    "INSERT INTO job VALUES (?,?)",
                    [
                        ("contract", json.dumps(contract)),
                        ("release", json.dumps({"passed": True, "inventory_sources": 1})),
                    ],
                )
                db.execute(
                    "INSERT INTO source VALUES (?,?,?,?,?,?)",
                    (
                        source,
                        "active",
                        row["s3_key"],
                        int(row["size"]),
                        row["etag"],
                        "{}",
                    ),
                )
                evidence = {
                    "source_sha256": source,
                    "input_sha256": source,
                    "source_hash_status": "verified",
                    "packing": {
                        "modes": dict.fromkeys(DIEC_MODES, "success"),
                        "reports": {mode: {"status": "success"} for mode in DIEC_MODES},
                    },
                }
                blob = gzip.compress(json.dumps(evidence).encode(), mtime=0)
                db.execute(
                    "INSERT INTO result VALUES (?,?,?,?,?,?,?)",
                    (
                        source,
                        "success",
                        "not_detected",
                        1,
                        int(row["size"]),
                        blob,
                        sha256(blob).hexdigest(),
                    ),
                )

    output = tmp_path / "review"
    build = [
        "data",
        "dataset-storage",
        "audit-table",
        "--dataset",
        "vera",
        "--audit",
        method,
        "--output-dir",
        str(output),
    ]
    left, right = (["--job-dir", str(job)] for job in jobs)
    assert cli.main([*build, *left, "--publish"]) == 2
    assert "Missing: 1" in capsys.readouterr().err
    assert cli.main([*build, *left, *left, "--publish"]) == 2
    assert "overlap" in capsys.readouterr().err
    assert bucket.writes == []
    assert cli.main([*build, *right, *left]) == 0
    capsys.readouterr()
    table = output / f"{method}.csv"
    with table.open(newline="") as stream:
        reader = csv.DictReader(stream)
        records = list(reader)
    assert len(reader.fieldnames) == columns
    assert [row["sha256"] for row in records] == sorted(row["sha256"] for row in rows)
    key = f"audit/{method}.csv"
    assert cli.main([*build, *left, *right, "--publish"]) == 0
    assert json.loads(capsys.readouterr().out)["key"] == key
    assert cli.main([*build, *right, *left, "--publish"]) == 0
    assert bucket.writes == [key, "dataset.json"]
    assert bucket.objects[key] == table.read_bytes()
    assert dataset_storage.verify_dataset("vera")["checked_artifacts"] == 2
    fetched = dataset_storage.fetch_dataset("vera", tmp_path / "fetched", artifacts=(method,))
    assert fetched[method].read_bytes() == table.read_bytes()
