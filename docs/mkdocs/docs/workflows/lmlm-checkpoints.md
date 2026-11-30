# LMLM checkpoint and MalConvGCT workflows

These workflows use a frozen cohort derived from the
[official RanDS release](../datasets/rands.md). Choose the experiment
configuration through the [study protocol](research-protocol.md). Keep the
resolved configuration, split identity and measurements with the private run.

| ID | Workflow | Configuration |
| --- | --- | --- |
| A | Evaluate the intact released EXE BiMamba detector. | `configs/experiments/rands-lmlm-a.yaml` |
| C | Adapt a released EXE BiMamba masked-language-modeling checkpoint for binary classification. | `configs/experiments/rands-lmlm-c.yaml` |
| E1 | Train the original MalConvGCT implementation on complete RAW PEs. | `configs/experiments/rands-lmlm-e1.yaml` |
| E2 | Train the LMLM MalConvGCT implementation on the configured RAW byte prefix. | `configs/experiments/rands-lmlm-e2.yaml` |

## Prepare a frozen cohort

Fetch the released EXE manifest once extraction is complete. The metadata
protocol also requires a complete private audit of exact model inputs before
sampling. It rejects mismatched or incomplete evidence. Pin the tokenizer,
input limits, group digest, label policy and split with the cohort.

```bash
profile=malweave-worker
uv run --locked malweave data dataset-storage fetch --dataset rands --profile "$profile" \
  --artifact rands-benign --artifact rands-ransomware --artifact exe-manifest
uv run --locked malweave experiment freeze-rands-metadata \
  --metadata-dir data/interim/rands/metadata \
  --exe-manifest data/interim/rands/representations/exe/manifest.csv \
  --experiment configs/experiments/rands-lmlm-c.yaml \
  --input-audit /private/rands/input-audit --output-dir /private/rands/cohort
uv run --locked malweave experiment stage-rands-exe \
  --split-manifest /private/rands/cohort/split.csv --exe-root /private/rands/exe
```

Store the `split.csv`, `excluded.csv` and `summary.json` together. Full EXE and
model-input digests answer different leakage questions. Check the RAW input
identity for each MalConvGCT representation and review collisions before
training. EXE staging uses the private AWS profile and verifies object bytes.

## A on Kaggle, intact detector and test-only evaluation

Use a compatible safetensors detector and its paired tokenizer. Run `probe-a`
on synthetic input to verify GPU capacity. The A notebook configures the probe
with a private bundle URL, byte size and SHA-256. For test-only evaluation,
stage the frozen cohort and test EXEs with their relative paths preserved.

```bash
uv run --locked --no-default-groups --group gpu malweave experiment evaluate-a \
  --experiment configs/experiments/rands-lmlm-a.yaml \
  --checkpoint /private/detector --split-manifest /private/rands/cohort/split.csv \
  --exe-root /private/rands/exe --output-dir /private/rands/a-test --device cuda:0
```

`--max-samples` and `--max-seconds` pause after a committed prediction. Resume
with the same output directory and `--resume`. Keep the complete output
directory to resume on another worker. `metrics.json` is written once all test
sources succeed.

## C, BiMamba fine-tuning

C loads a released EXE BiMamba MLM backbone from safetensors and initializes a
binary classification head. Use the tokenizer distributed with the checkpoint.
The input adapter verifies full EXE identity and applies the configured byte
and token limits. The tokenizer maps bytes to contiguous characters and retains
BOS/EOS. The model, optimizer and schedule settings live in the C configuration.

```bash
uv run --locked --no-default-groups --group gpu malweave experiment train \
  --track mamba --experiment configs/experiments/rands-lmlm-c.yaml \
  --checkpoint /private/lmlm/checkpoint --split-manifest /private/rands/cohort/split.csv \
  --exe-root /private/rands/exe --artifact-root /private/rands/runs \
  --run-id rands-bimamba-finetune-seed0 --device cuda:0 \
  --gradient-accumulation-steps 64 --seed 0
```

Use `--max-updates` for a capacity run that preserves the configured training
schedule. Resume the same run with `--resume`, retaining the checkpoint,
configuration and split. Validation ROC-AUC selects the model used for final
test evaluation. The run stores the best model, durable optimizer state,
training history, metrics and private predictions.

## E1 and E2, MalConvGCT

| Setting | E1 | E2 |
| --- | --- | --- |
| RAW input | Entire PE | At most 1,048,574 RAW bytes plus BOS/EOS |
| Byte encoding | Byte + 1, PAD 0 | Byte + 7, PAD 0, BOS 3, EOS 4 |
| Kernel and stride | 256 and 64 | 64 and 64 |
| Batch padding | Longest input | Longest input rounded to a multiple of eight |
| Physical and effective batch | 1 and 128 | 64 and 64 |

Stage original PEs under the source layout expected by `--raw-root` and
`--raw-samples-dir`. Use `experiment train --track malconvgct` with the frozen
split, `--raw-root`, `--exe-root`, and the selected experiment YAML. Use
`--gradient-accumulation-steps 128` for the E1 configuration and `1` for E2.
The configuration defines the full optimizer, validation and schedule policy.
Both readers verify complete source digests. Resume E1 or E2 with the same run
ID and `--resume`. `--max-seconds` pauses after an optimizer boundary.

## E2 on Kaggle, synthetic capacity and recovery

The E2 notebook prepares synthetic RAW fixtures, runs a bounded training
session and saves recovery state in the notebook output. Use
`experiment prepare-e2-smoke` for synthetic local fixtures. Set the target token
limit and worker environment before measuring memory or throughput. Preserve
the run directory and frozen synthetic inputs to exercise fresh-process resume.

Use the [GPU environment guide](../development/environment.md#gpu-reproducibility)
for setup and compatibility checks. The [RanDS DIS/DEC workflow](data-preparation.md#streaming-rands-ghidra-disdec)
prepares disassembly and decompilation representations independently.
