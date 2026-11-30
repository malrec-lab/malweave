# Project structure

| Location | Responsibility |
| --- | --- |
| `configs/datasets/`, `configs/experiments/` | Versioned release and experiment settings without private inputs. |
| `malweave/data/` | Dataset registration, inventory validation, S3 IO, PE audits and representations. |
| `malweave/experiments/` | Cohorts, duplicate groups and split policy. |
| `malweave/models/` | Model architectures and checkpoint interfaces. |
| `malweave/training/`, `malweave/evaluation/` | Training and evaluation orchestration, state and outputs. |
| `malweave/cli.py` | Command parsing and delegation to package code. |
| `scripts/`, `notebooks/` | Job wrappers, configuration and presentation. |
| `tests/` | Synthetic tests organized by the source module they cover. |
| `docs/mkdocs/docs/` | Dataset cards, runnable workflows and environment setup. |
| `data/`, `models/`, `reports/` | Private local data, checkpoints, measurements and generated artifacts. |

## Shared data pipeline

| Module | Responsibility |
| --- | --- |
| `data/dataset_specs.py` | Dataset IDs, bucket slugs, release counts and dataset-specific artifacts. |
| `data/dataset_inventory.py` | Shared inventory schema, source identities and label joins. |
| `data/s3_layout.py`, `data/dataset_storage.py` | S3 paths, receipt validation, staging and evidence publication. |
| `data/dataset_audit.py`, `data/audit_reporting.py` | Native/.NET classification, durable results and exports. |
| `data/dataset_die.py`, `data/die_tools.py`, `data/pe_assessment.py` | Packing jobs, scanner setup and shared static checks. |
| `data/dataset_exe.py`, `data/exe_extraction.py`, `data/pe_sections.py` | EXE job coordination, source verification and section extraction. |

Register the dataset ID and source-specific properties in `dataset_specs.py`.
Use a dataset-scoped importer for the upstream archive, label mapping and
provenance. Publish the verified inventory through
`dataset_storage.publish_raw_release`. The shared runners consume the same
inventory schema and produce the artifact names in the [S3 layout](datasets/s3-layout.md).

## Reproducible runs

Record the release and inventory digest, input policy, split, resolved config,
source revision and locked environment in the private run directory. Retain
per-source evidence for audits and extraction, and store training checkpoints
and predictions with their corresponding metrics. Use the
[dataset catalog](datasets/index.md) for source scope and
[data preparation](workflows/data-preparation.md) for commands.
