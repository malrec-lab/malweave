# Environment and dependencies

| Component | Supported setup |
| --- | --- |
| uv | 0.11.9, enforced by `tool.uv.required-version`. |
| Python | CPython 3.12.12 by default. The supported range is 3.10 through 3.12. |
| Operating systems | Linux and macOS. DiE setup and the native GPU stack have separate requirements below. |

`pyproject.toml` declares dependency groups. `uv.lock` pins the resolved packages.

```bash
uv sync --locked
make check
```

`make check` checks the lock, Ruff lint and formatting, pytest and the strict
MkDocs build. Use `make docs-serve` for a local preview.

## Executable similarity tools

Install the locked similarity dependencies with `uv sync --locked --group
similarity`. This group pins py-TLSH 5.0.0. Build the shared `libfuzzy` library
from the upstream ssdeep 2.14.1 release and pass its path with `--libfuzzy`.
The near-copy workers record the TLSH version and library SHA-256 in their
private run evidence.

## Dataset S3 configuration

Set `AWS_DEFAULT_REGION=ap-southeast-1` and `MALWEAVE_S3_ACCOUNT_ID` to the
12-digit owner of the [official dataset buckets](../datasets/s3-layout.md).
Use a private AWS profile such as `malweave-worker`. If the profile belongs to
the bucket account, `aws sts get-caller-identity --profile malweave-worker`
shows the account ID. Use AWS profiles or private Kaggle Secrets for credentials.

- Staging needs `s3:GetObject` for the release receipt and selected artifacts.
- Audits need `s3:GetObject` for `representations/raw/*`. DiE also lists the RAW prefix to check the release.
- Job evidence publication needs read and write access to `audit/jobs/*/state.sqlite3`.
- Dataset audit table publication needs read and write access to the selected canonical CSV and `dataset.json`.
- EXE extraction needs RAW read access, EXE and job evidence write access and permission to update the release receipt.

The shared commands derive buckets from the configured account and dataset ID.
For RanDS commands with explicit prefixes, point `MALWEAVE_RANDS_RAW_S3_PREFIX`,
`MALWEAVE_RANDS_METADATA_S3_PREFIX`, `MALWEAVE_RANDS_EXE_S3_PREFIX` and
`MALWEAVE_RANDS_TRAIN_S3_PREFIX` at their corresponding paths in the RanDS bucket.
The [S3 layout](../datasets/s3-layout.md) specifies those paths.

Copy `.env.example` to a private `.env` when needed. The CLI loads it at launch.
Exported variables take precedence. Explicit CLI paths take precedence over
configured defaults. Use `MALWEAVE_DATA_DIR`, `MALWEAVE_MODELS_DIR` and
`MALWEAVE_REPORTS_DIR` for private roots. Set `MALWEAVE_RANDS_DIR` and
`MALWEAVE_RANDS_METADATA_DIR` for commands that read local source trees.

## Dependency groups

The default `dev` group includes `test`, `lint`, `docs` and `train`. The `train`
group provides boto3 and training dependencies. Audit notebooks pin boto3
explicitly. Put new dependencies in the smallest applicable group and update
`pyproject.toml` and `uv.lock` together.

## Static analysis tools

Native/.NET uses `pefile` and `dnfile`. EXE extraction uses `lief`. The lock
pins their versions. For packing, install DiE 4.0.0 on Linux x86-64 with glibc
2.35 or newer and `curl`, `file` and `dpkg-deb` available.

```bash
uv run --locked --no-default-groups malweave data die-setup
```

The installer verifies the CLI and runtime archives and stages the signature
rules under `data/external/tools/die-4.0.0/`.

### Packing tool versions

| Tool | Version | Timeout |
| --- | --- | --- |
| `diec` | 4.0.0 | 120 seconds per `recursive`, `deep` or `heuristic` scan. |
| `file -b` | 5.45 in the reference Kaggle CPU environment, Ubuntu package `1:5.45-3build1` for Ubuntu 24.04 amd64. | 10 seconds per source. |

The reference `file` executable has SHA-256
`6741f44dde8e51309325c8bcf88ee16bc1e022985d584415680484c11ee89e0d`.
`dataset-die` selects `file` from the worker's `PATH` and writes its executable
hash as `file_sha256` in `tools.json`. Run `file --version` to record the version
on a worker. Match the executable hash when resuming a job across environments.
[Ubuntu file package](https://mirrors.edge.kernel.org/ubuntu/pool/main/f/file/file_5.45-3build1_amd64.deb)

The optional [DIS/DEC workflow](../workflows/data-preparation.md#streaming-rands-ghidra-disdec)
uses Ghidra 11.2.1 and a full JDK 21. Set `GHIDRA_ROOT` and `JAVA_HOME` and
run `make e2e-ghidra` before processing original PEs.

## GPU reproducibility

The `gpu` group pins native Mamba and causal-convolution wheels for CPython
3.12 on Linux x86-64 and the Torch 2.6 CUDA 12 ABI.

```bash
uv sync --locked --python 3.12.12 --no-default-groups --group gpu
```

Run a synthetic capacity check on the target GPU. Record GPU, driver, CUDA,
Torch, native kernels, precision, effective batch, peak memory and throughput
with the private run. Use the [checkpoint workflows](../workflows/lmlm-checkpoints.md)
for training and evaluation commands.
