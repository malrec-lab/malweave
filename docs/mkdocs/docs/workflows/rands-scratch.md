# RanDS EXE scratch training

This workflow trains a bidirectional Mamba classifier on EXE bytes from the
[official RanDS release](../datasets/rands.md). The architecture, tokenizer,
split and optimizer settings live in `configs/experiments/rands-exe-scratch.yaml`.
The [research overview](research-protocol.md) describes its role in the study.

## Inputs and split

Use the [shared EXE extraction workflow](data-preparation.md#shared-s3-exe-extraction)
to publish the source-to-EXE manifest. Configure the AWS profile and the
RanDS EXE, metadata and experiment prefixes described in the
[environment guide](../development/environment.md#dataset-s3-configuration).
The preparation command checks the staged EXE count against the experiment
config and verifies EXE content against the manifest.

Preparation quarantines EXE groups containing conflicting class labels and
selects one representative per consistent exact-content group. It produces
an independent 70/15/15 group-aware split and records exclusions. Training fits
BPE on the training partition. The token cache records lengths and preserves
BOS/EOS within the configured context. The full EXE files remain the digest source.

## Run

Use the locked environment and compatible native CUDA kernels. Run a
synthetic smoke on the target worker to validate the kernel and recovery path.

```bash
uv run --locked --no-default-groups --group gpu malweave experiment rands-smoke \
  --work-dir data/interim/rands-scratch/gpu-smoke --device cuda:0
uv run --locked malweave experiment rands-check
uv run --locked malweave experiment rands-prepare --download
uv run --locked --no-default-groups --group gpu malweave experiment rands-train \
  --run-id rands-exe-scratch-seed42 --device cuda:0 --max-steps 10
```

`rands-prepare --download` stages EXEs and the two source metadata CSVs. The
prepared inputs default to `data/processed/rands-scratch/inputs`; check
`prepared.json` for coverage and class counts. `--max-steps` is the total
optimizer update at which to pause. Repeat the training command with `--resume`
and the same run ID, omitting `--max-steps` to continue the configured schedule.

## Outputs and recovery

The run directory defaults to `data/processed/rands-scratch/runs/<run-id>/`.
It holds the resolved configuration, split, exclusions, tokenizer, checkpoint
state, history, metrics and predictions. Resume checks the saved run identity
and restores model, optimizer, scheduler and random state.

When `MALWEAVE_RANDS_TRAIN_S3_PREFIX` is configured, the runner uploads
checksummed checkpoint artifacts before replacing `latest.json`. Keep the
objects referenced by that pointer available for recovery. A worker can restore
that state with `--resume` after staging matching inputs and configuration.
