# Local data layout

| Directory | Contents |
| --- | --- |
| `raw/` | Immutable source downloads. |
| `external/` | Third-party tools and private deployment inputs. |
| `interim/<dataset>/` | Verified `dataset.json`, `inventory.csv` and requested metadata staged from S3. An import job can write `raw-import/` here. |
| `processed/audit/jobs/<job-id>/` | Audit and EXE job state, evidence and exports. |
| `processed/` | Private prepared experiment inputs and run artifacts. |

Use the official releases in the [dataset catalog](../docs/mkdocs/docs/datasets/index.md).
The [S3 layout](../docs/mkdocs/docs/datasets/s3-layout.md) defines artifact names
and job IDs. For staging and processing commands, see [data preparation](../docs/mkdocs/docs/workflows/data-preparation.md).

Keep samples, inventories, credentials and generated outputs outside Git.
