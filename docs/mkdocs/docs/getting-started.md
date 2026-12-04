# Getting started

Install uv 0.11.9 and run from the repository root.

```bash
uv sync --locked
make check
```

The canonical Python version is 3.12.12. Synthetic tests use fixtures and can
run without downloading a dataset. See the [environment guide](development/environment.md)
for supported runtimes and dependency groups.

For corpus work, configure the
[private AWS profile](development/environment.md#dataset-s3-configuration),
choose a release from the [official dataset catalog](datasets/index.md) and
[stage its inventory](workflows/data-preparation.md#download-a-published-inventory).
Use the same release receipt on local and Kaggle workers.

For research changes, read the [research overview](workflows/research-protocol.md)
and [onboarding guide](onboarding.md). Use [project structure](project-structure.md)
to locate the code and tests.
