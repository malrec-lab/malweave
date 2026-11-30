# Notebooks

Use notebooks for configuration, invocation and presentation. Run them from the
uv-locked environment and keep credentials, samples and outputs private. See
[AGENTS.md](../AGENTS.md) for the notebook naming and code conventions.

## Model Checks

`01-mw-e2-kaggle-smoke.ipynb` is the synthetic-only E2 capacity/resume notebook.
It calls the shared MalWeave CLI from a uv-locked environment, has no outputs or
credentials, and does not acquire RanDS. Follow the maintained
[E2 guide](../docs/mkdocs/docs/workflows/lmlm-checkpoints.md#e2-on-kaggle-synthetic-capacity-and-recovery)
for its feasibility settings, restoration steps and limits.

`02-mw-a-kaggle-probe.ipynb` measures the intact released detector in FP32 with
native Mamba kernels on one Kaggle GPU. It verifies a private source/checkpoint
bundle, uses synthetic bytes and a maximum-length token capacity case, and exports
logs/memory/timing reports. It has no stored outputs, credentials or RanDS samples.
It does not train or run the full RanDS test. Follow the maintained
[A guide](../docs/mkdocs/docs/workflows/lmlm-checkpoints.md#a-on-kaggle-intact-detector-and-test-only-evaluation)
for bundle parameters, the separate test evaluator and recovery requirements.

## Dataset audits

| Workflow | Template |
| --- | --- |
| DiE 4.0.0 packing, 120 seconds per mode | [Shared packing notebook](08-mw-die-packing.ipynb) for `rands`, `vera`, `rawmal` and `assemblage`. |
| Native/.NET | [VERA](04-mw-vera-audit-full.ipynb), [RanDS](05-mw-rands-audit.ipynb), [Assemblage](06-mw-assemblage-audit.ipynb), [RawMal-TF](07-mw-rawmal-audit.ipynb) |

### Prepare the source bundle

Use the same committed revision on local and Kaggle workers. From the repository
root, set `PRIVATE_BUNDLE_URI` to the S3 destination for a private source archive.

```bash
git archive --format=tar.gz --prefix=repo/ -o /tmp/malweave-audit-source.tar.gz HEAD
aws s3 cp /tmp/malweave-audit-source.tar.gz "$PRIVATE_BUNDLE_URI" --profile malweave-worker
wc -c < /tmp/malweave-audit-source.tar.gz
shasum -a 256 /tmp/malweave-audit-source.tar.gz
```

Create a Kaggle secret with the JSON receipt below. Use `MALWEAVE_DIE_INPUTS` for
packing and the secret name declared in the native/.NET template for that audit.
Use the archive's integer byte count and lowercase SHA-256.

```json
{
  "bucket": "your-private-bundle-bucket",
  "key": "audit/kaggle/inputs/malweave-audit-source.tar.gz",
  "bytes": 123456,
  "sha256": "replace-with-the-archive-sha256"
}
```

### Configure and run DiE

Import the shared packing notebook as a private CPU notebook with Internet
access. Attach the bundle receipt and `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` under **Add-ons → Secrets**. Attach `AWS_SESSION_TOKEN`
for temporary credentials. Set `ACCOUNT_ID` to the dataset bucket owner or
attach `MALWEAVE_S3_ACCOUNT_ID`. The notebook fetches the official inventory and
any registered DiE labels. The AWS profile needs read access to the bundle,
release receipt, inventory, applicable labels and RAW objects, plus RAW listing.

- For a full dataset, set `DATASET`, leave `PARTS = 1` and `LIMIT = None`.
- For a parallel run, use the same `DATASET`, `PARTS`, source bundle and
  `INVENTORY_SHA256` in every copy. Set `PART` to each index from `1` to `PARTS`.
  Read `INVENTORY_SHA256` from `dataset.json` at `digests["inventory.csv"]`.
  SHA-256 sorting and round-robin selection give stable, disjoint parts. The
  notebook derives a separate `JOB_ID` for each part.
- Use **Save Version → Save & Run All**. The runner requests a controlled stop
  after `SESSION_HOURS` (10 hours by default) and saves the checkpoint in output.

### Output and recovery

Packing writes one directory per job at `/kaggle/working/<job-id>/`. Use the
Kaggle CLI to download the selected notebook version from the repository root.

```bash
notebook=owner/notebook-slug/3
kaggle kernels output "$notebook" -p data/processed/audit/jobs
```

Run this command for every part. The output retains the job directory name
under `data/processed/audit/jobs/`.

| File | Contents |
| --- | --- |
| `state.sqlite3` | Consistent backup of per-source audit evidence and progress. |
| `summary.json` | Totals, outcomes, `pending`, process exit code and interruption state. |
| `progress.json`, `console.log` | Latest progress snapshot and streamed log. |
| `tools.json`, `release-audit.json` | Tool, rule and timeout identities and release check. |
| `packing.csv` | Shared 11-column export when that job has no pending sources. |
| `sha-list.txt` | The exact source selection for a split notebook. |

The export uses the following column order. RawMal-TF also keeps its source
label details in SQLite.

```text
dataset,sha256,source_label,status,packing,recursive_status,deep_status,heuristic_status,bytes_downloaded,runtime_seconds,evidence_sha256
```

A split run produces these files per part. Download all completed jobs and
use [the dataset audit table command](../docs/mkdocs/docs/workflows/data-preparation.md#build-and-publish-the-dataset-audit-table)
to build one `packing.csv` or `native-dotnet.csv` from their SQLite evidence.
Review the resulting table and publish it under the canonical audit path.

To resume, attach the saved output and set `RESUME_DB` to its `state.sqlite3`.
Reuse the same bundle, inventory, selection and tool settings, including
matching `file` and DiE binaries and DiE rules. A local worker can inspect or
export saved SQLite evidence. Resuming the scan also requires matching the job's
checksummed runner and tools. A hard stop can occur before the SQLite backup is
saved. See [save a completed audit on S3](../docs/mkdocs/docs/workflows/data-preparation.md#save-a-completed-audit-on-s3)
for publishing the SQLite evidence from a reviewed job.
