# Research configuration

Commit non-sensitive settings. Store the resolved config with the private run.
Use the [study protocol](../docs/mkdocs/docs/workflows/research-protocol.md) to
select the experiment and cohort.

| Configuration | Purpose |
| --- | --- |
| `datasets/rands-raw-2026.yaml` | RanDS release and RAW audit expectations. |
| `experiments/rands-lmlm-a.yaml` | Test-only evaluation of the intact released EXE detector. |
| `experiments/rands-lmlm-c.yaml` | Fine-tuning a released EXE BiMamba MLM checkpoint. |
| `experiments/rands-lmlm-e1.yaml` | Original MalConvGCT with whole RAW PE input. |
| `experiments/rands-lmlm-e2.yaml` | LMLM MalConvGCT with a bounded RAW prefix and source encoding. |
| `experiments/rands-exe-scratch.yaml` | Supervised EXE training with random initialization and train-only BPE. |
| `storage/` | Example AWS access policies. |

See the [checkpoint and MalConvGCT workflows](../docs/mkdocs/docs/workflows/lmlm-checkpoints.md)
and [scratch workflow](../docs/mkdocs/docs/workflows/rands-scratch.md) for commands.
