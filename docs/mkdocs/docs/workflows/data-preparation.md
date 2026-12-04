# Data preparation

The [official MalWeave datasets](../datasets/index.md) share one workflow for
staging their inventories, auditing RAW PEs and extracting EXE bytes. Run the
commands from the repository root. Configure the
[private AWS profile and environment](../development/environment.md#dataset-s3-configuration)
first and use the [artifact names and job IDs](../datasets/s3-layout.md#naming-conventions)
throughout the run.

## Download a published inventory

```bash
profile=malweave-worker
dataset=vera
uv run --locked malweave data dataset-storage verify --dataset "$dataset" --profile "$profile"
uv run --locked malweave data dataset-storage fetch --dataset "$dataset" --profile "$profile"
```

Set `dataset` to `rands`, `vera`, `rawmal` or `assemblage`. `verify` checks
artifact checksums against `dataset.json`. `fetch` stages the receipt and
inventory under `data/interim/<dataset>/`. Request additional artifacts with
repeatable `--artifact` flags. Add `--artifact inventory` when fetching
metadata together with the inventory. Use `--output-dir` to stage on a private
volume.

| Dataset | Metadata artifact IDs |
| --- | --- |
| RanDS | `rands-benign`, `rands-ransomware` |
| VERA | `vera-occurrences`, `vera-classification` |
| RawMal-TF | `rawmal-labels` |

Use `--artifact exe-manifest`, `--artifact packing` or `--artifact native-dotnet`
for a derived table registered in the receipt.

### Stage RanDS

```bash
uv run --locked malweave data dataset-storage fetch --dataset rands --profile "$profile" \
  --artifact inventory --artifact rands-benign --artifact rands-ransomware
```

The staged inventory and receipt are under `data/interim/rands/`. The source
CSV files are `metadata/Benign.csv` and `metadata/Ransomware.csv` relative to
that directory.

## Native/.NET dataset audit

```bash
job="data/processed/audit/jobs/${dataset}-native-full"
uv run --locked malweave data dataset-audit run --dataset "$dataset" \
  --job-dir "$job" --profile "$profile" --workers 16
uv run --locked malweave data dataset-audit status --job-dir "$job"
uv run --locked malweave data dataset-audit export --job-dir "$job"
```

Each worker downloads one complete original PE, checks its ETag, byte size and
SHA-256, and removes the temporary PE after assessment. SQLite records the
verdict and its evidence before the worker takes another source.

The audit reads `Machine`, `OptionalHeader.Magic`, the directory and section
tables, and the CLR directory. A complete header with no declared CLR entry or
with zero CLR RVA and size is `native`. With a populated CLR directory, dnfile
checks the CLR header, metadata root and tables stream. Readable metadata gives
`dotnet`. Recognized malformed CLR metadata gives `dotnet_invalid`. Incomplete
headers, inconsistent CLR fields and other parser failures give `unknown` with
a reason. Runtime and architecture are independent. An x86-32 cohort can require
`Machine == I386 (0x014C)` and `OptionalHeader.Magic == PE32 (0x010B)` separately.

The 12-column `native-dotnet.csv` includes the source label, runtime label,
architecture fields, CLR presence, status and reason. SQLite retains detailed
header checks, CLR flags and parser evidence. Use `report` for aggregate results.
`--retry-errors` retries recorded transfer failures. Resolve identity mismatches
against the published inventory. Unresolved transfer or identity failures block
export.

## Shared DiE packing audit

```bash
uv run --locked --no-default-groups malweave data die-setup
job="data/processed/audit/jobs/${dataset}-die-full"
mkdir -p "$job"
set -o pipefail
uv run --locked malweave data dataset-die run --dataset "$dataset" \
  --job-dir "$job" --profile "$profile" --workers 16 --timeout-per-mode 120 \
  2>&1 | tee -a "$job/console.log"
uv run --locked malweave data dataset-die status --job-dir "$job"
uv run --locked malweave data dataset-die export --job-dir "$job"
```

The runner checks the published inventory before scanning. Each worker verifies
one original PE and runs `file` with a 10-second timeout. It then runs DiE 4.0.0
in `recursive`, `deep` and `heuristic` mode with **120 seconds for each mode**.
The job records scanner and rule digests, the mode outputs and errors, and
per-source outcomes in SQLite. See the
[packing tool versions](../development/environment.md#packing-tool-versions)
for the installed DiE bundle and reference `file` executable.

`obfuscated` means a valid mode report contains a matching detection.
`not_detected` requires three successful negative reports. A source with no
matching detection and incomplete mode evidence is `unknown`. Export writes
an 11-column `packing.csv` once all selected sources have an outcome. Add
`--retry-errors` to retry transport failures. For RawMal-TF, pass
`--labels-csv data/interim/rawmal/metadata/labels/rawmal-task-labels.csv` after
fetching `rawmal-labels`.

### Select sources and resume

Both audits accept `--limit` to cap attempts per invocation and `--sha-list` for
a fixed source subset. `scripts/pilot_sample.py` can generate a deterministic
subset from the inventory. Reuse the job directory to continue with the same
inventory, subset and settings. Use a distinct job ID when the input or scan
contract changes. Use the [shared DiE notebook and output guide](https://github.com/malrec-lab/malweave/tree/main/notebooks)
for any of the four datasets on Kaggle. The notebook invokes `dataset-die` and
uses the same `state.sqlite3` and 11-column `packing.csv` as the local CLI.
A split run pins the inventory SHA-256 and keeps a separate job directory for
each `sha-list.txt`. Compare `tools.json` when moving a checkpoint between
workers. Resuming requires the same source selection, runner, `file` and DiE
binaries, rules and timeouts.

## Shared S3 EXE extraction

```bash
job="data/processed/audit/jobs/${dataset}-exe-full"
uv run --locked malweave data dataset-exe --dataset "$dataset" --job-dir "$job" \
  --profile "$profile" --workers 16
```

Each worker verifies the original PE and passes it to an isolated LIEF process.
The extractor concatenates sections marked executable or code in section-table
order, clipping byte ranges to the file end or the next section. SQLite records
per-source outcomes and structured LIEF evidence. Identical EXE bytes share an
S3 object keyed by EXE SHA-256. The runner reserves 5 GiB of free disk in addition
to its active staging needs and starts a new source as a worker becomes free.

Use `--limit` for a bounded run and `--resume` with the same job directory to
continue. At completion the runner writes and registers
`representations/exe/manifest.csv` and publishes the SQLite state under
`audit/jobs/<job-id>/state.sqlite3`. Fetch `exe-manifest` to join the extraction
outcomes back to source records.

On Linux, the default LIEF address-space limit is 1,024 MiB per process. For a
source that exceeded this limit, resume the same job with `--lief-memory-mib 2048`
to use a 2 GiB limit. The runner retries failed sources before pending sources and
records the configured limit in new per-source evidence. The inventory,
selection, LIEF version, and extraction algorithm still have to match.

### Merge and publish split EXE jobs

Use the [shared EXE notebook](https://github.com/malrec-lab/malweave/tree/main/notebooks)
for private Kaggle runs. The equivalent CLI uses `--part`, `--parts`,
and `--inventory-sha256`, with a different job directory per part. Parts use
round-robin selection in sorted source SHA-256 order. Their source sets are
disjoint and their sizes differ by at most one.

Use the same bundle, LIEF 0.15.1 and inventory digest for all parts.
The split workers upload the derived EXE objects during processing and save
SQLite evidence locally. The combined job publishes the full manifest. Resume
a part with its original code, selection, and checkpoint.

Download every completed notebook version and keep each job under
`data/processed/audit/jobs/<job-id>/`. Pass all directories to the CLI
with one `--job-dir` per part. Set `job1` through `job5` to your actual paths.

```bash
jobs=(--job-dir "$job1" --job-dir "$job2" --job-dir "$job3" --job-dir "$job4" --job-dir "$job5")
uv run --locked malweave data dataset-storage exe-manifest \
  --dataset "$dataset" --profile "$profile" "${jobs[@]}"
```

The command checks the pinned inventory and extractor, validates partition
membership, and requires a terminal outcome for every source. Review
`data/processed/audit/releases/<dataset>/manifest.csv` and the reported counts
and checksum. Repeat the command with `--publish` to store each SQLite snapshot
under `audit/jobs/<job-id>/state.sqlite3` and register the single
`representations/exe/manifest.csv` in `dataset.json`. Use
`dataset-storage verify` to check the registered manifest checksum.

### Pilot executable near-copy grouping

Run E1.2 on a small, predefined reference pool after reviewing the EXE
manifest and applying the study's eligibility rules. Keep calibration and
verification pools separate by base binary. Prepare a private text file of
eligible source SHA-256s (one per line), local EXE objects at their canonical
paths, and the matching completed SQLite checkpoints. Use the upstream
ssdeep 2.14.1 `libfuzzy` shared library (`.so` on Linux, `.dylib` on macOS).

```bash
uv run --locked --group similarity python -m malweave.data.near_copy_pilot \
  --sources "$sources" --exe-root "$exe_root" --exe-state "$checkpoint" \
  --libfuzzy "$libfuzzy" --output-dir "$job" \
  --exe-tlsh "$t_exe" --section-tlsh "$t_sec" --ssdeep "$s" \
  --min-section-bytes "$m"
```

Repeat `--exe-state` for disjoint completed parts. The pilot reads section
boundaries from LIEF evidence and checks them against the verified EXE
stream. It reports TLSH candidate hits for both branches, one-to-one section
matches, matched bytes and both coverage denominators, independent EXE
SHA-256 edges, components and bridges in `e12-pilot.json`. The fuzzy coverage
gate is fixed at 80% per PE. Source failures are recorded and cause a nonzero
exit; a report with missing evidence does not freeze groups.

This exact all-pairs scan is a reference for small pools. Review candidate
recall, false merges, digest failures and bridges on independent evidence
before locking thresholds or using an indexed search on the full cohort.
Keep the source list, checkpoints and reports private.

### Run the VERA near-copy scan on Kaggle

Prepare a private scan plan from the frozen cohort, its pinned release
manifests, and completed EXE checkpoints. The plan carries the selected LIEF
evidence, so workers fetch EXE representations without reopening RAW PEs.

```bash
uv run --locked python scripts/prepare-near-copy-plan.py \
  --freeze "$freeze" --releases "$release_root" --jobs "$exe_jobs" \
  --output "$private_plan"
```

Use `notebooks/11-mw-vera-near-copy.ipynb` as a private CPU notebook with
Internet enabled. Supply a private, checksum-pinned S3 bundle with `repo/`
(including the scan code and lockfile), `plan.sqlite3`, and the upstream
ssdeep 2.14.1 `ssdeep.tar.gz`. Attach its receipt as
`MALWEAVE_NEAR_COPY_INPUTS` and use the AWS Kaggle Secrets described in the
notebook. Use a separate run directory for each threshold configuration.

The worker keeps exact EXE groups, scans distinct executable section layouts,
and skips fuzzy pairs that cannot reach 80% coverage on both sides even with
a perfect match. Candidate counts describe the size-feasible comparisons
over those layouts. In `state.sqlite3`, the worker retains accepted pair
evidence, failures, and completed scan rows together. Reuse the same plan,
code, tools, and thresholds and set `RESUME_DB` to a prior private checkpoint
to continue. Review `coverage.json`, `summary.json`, and the private component
and bridge reports. Groups remain provisional pending independent E1.2
verification.

For the leakage-focused grouping experiment, set `STREAM_SSDEEP_OR = True`
in the notebook. A size-feasible pair becomes an edge if either TLSH branch
passes or the whole EXE stream reaches the ssdeep threshold. This experiment
skips section confirmation: the 80% size ratio is a feasibility filter and
does not measure matching bytes. The checkpoint records which signals support
each edge. Use a fresh checkpoint and review newly merged groups, label mixes,
and fold balance before adopting the grouping rule.

## Save a completed audit on S3

```bash
uv run --locked malweave data dataset-storage publish-audit --dataset "$dataset" \
  --job-dir "$job" --profile "$profile"
```

Use the job directory for the completed native/.NET or DiE audit. The command
verifies source identities against the release, then publishes a consistent
SQLite snapshot to `audit/jobs/<job-id>/state.sqlite3`. DiE publication requires
version 4.0.0 and a 120-second timeout per mode. Unresolved transport and
identity failures block publication. Repeating publication with the same job
ID and evidence reuses the object.

### Build and publish the dataset audit table

Download completed Kaggle outputs into `data/processed/audit/jobs/<job-id>/`.
Pass every completed job directory to `audit-table`. The command reads each
`state.sqlite3` and rebuilds a single CSV using the shared export schema. It
compares tool and classifier settings and requires exactly one result per
published source SHA-256. It rejects incomplete jobs, overlapping selections
and source identity or transfer failures.

```bash
dataset=vera
audit=packing
jobs=(--job-dir data/processed/audit/jobs/vera-die-full)
uv run --locked malweave data dataset-storage audit-table --dataset "$dataset" \
  --audit "$audit" --profile "$profile" "${jobs[@]}"
```

For a split run, include one `--job-dir` per part in `jobs`. For native/.NET,
set `audit=native-dotnet` and list its job directories. Review
`data/processed/audit/releases/<dataset>/packing.csv` or `native-dotnet.csv`
before publishing. The file includes explicit tool outcomes or runtime verdicts
for all sources.

```bash
uv run --locked malweave data dataset-storage audit-table --dataset "$dataset" \
  --audit "$audit" --profile "$profile" "${jobs[@]}" --publish
uv run --locked malweave data dataset-storage verify --dataset "$dataset" --profile "$profile"
```

`--publish` rechecks the jobs and registers the CSV checksum in `dataset.json`.
It writes the single table to `audit/packing.csv` or `audit/native-dotnet.csv`.
Re-publishing the same table is safe. A different object at the canonical path
requires review before it can be replaced. Use `publish-audit` for per-job
SQLite evidence. The resulting layout is defined in the [S3 dataset layout](../datasets/s3-layout.md).

## Import the official RanDS RAW archive

Use the [upstream RanDS archive](../datasets/rands.md) to publish a RAW release.
Set `MALWEAVE_RANDS_ZIP_PASSWORD` in the private environment according to the
upstream access instructions. The plan pins archive identity, source paths and
labels. The run verifies CRC, SHA-256 and the S3 upload checksum. Choose a local
ZIP for predictable IO or use the importer's bounded Drive ranges.

```bash
job=data/interim/rands/raw-import
archive=/path/to/RanDS_PE_Dataset.zip
uv run --locked malweave data rands-import-raw plan --job-dir "$job" --archive "$archive" --parts 10
uv run --locked malweave data rands-import-raw run --job-dir "$job" --profile "$profile" \
  --all --archive "$archive" --extract-workers 4 --workers 16
uv run --locked malweave data rands-import-raw finalize --job-dir "$job" --profile "$profile"
```

Reuse the plan and destination on resume. `--part N` selects one part. Omit
`--archive` from plan and run to use Drive. Finalization verifies the complete
S3 inventory and publishes it with the two original CSVs and the `raw-verified`
receipt.

## Streaming RanDS Ghidra DIS/DEC

This workflow extracts disassembly and decompilation views. Install Ghidra and
Java using the [environment guide](../development/environment.md), then run
`make e2e-ghidra` on synthetic inputs. Set `MALWEAVE_RANDS_METADATA_S3_PREFIX` to
the official RanDS bucket's `metadata/` prefix.

```bash
die_job=data/processed/audit/jobs/rands-ghidra-packing-full
ghidra_job=data/processed/audit/jobs/rands-ghidra-disdec-pilot
uv run --locked --no-default-groups malweave data rands-die run --job-dir "$die_job"
uv run --locked --no-default-groups malweave data rands-ghidra run \
  --die-job "$die_job" --job-dir "$ghidra_job" \
  --analyze-headless "$GHIDRA_ROOT/support/analyzeHeadless" --limit 32
uv run --locked --no-default-groups malweave data rands-ghidra status --job-dir "$ghidra_job"
```

`rands-die` produces the release and packing evidence used by `rands-ghidra`.
Admission requires metadata `Arch=I386`, `Packed=false` and three valid negative
DiE reports. The selection records reasons for excluded sources. The Ghidra
runner verifies each download and processes at most 16 sources at once. The
separate DIS and DEC processes use a 1,024 MiB JVM heap by default. The runner
can stage one additional batch and keeps complete and partial outputs in the
private job directory. Measure memory, disk, throughput and failure rates with
the bounded run before scheduling the complete set.

`state.sqlite3` retains selection, per-view commands, outcomes and output
digests. `status` reports progress. The runner creates local manifests and
`representations/dis/` and `representations/dec/` inside the job directory.
Rerun the same contract to process uncommitted views. The experimental
`--execution-mode shared-full` uses one analysis for both views.
