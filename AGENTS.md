# MalWeave agent instructions

## Working agreement

- Write maintained docs in English. Describe the official releases, supported commands and artifact layout in the present tense. Keep execution history and measurements in private run records.
- Distinguish a paper protocol from a research extension. Record the configuration and rationale for each approved deviation. Keep study design and approvals in the researcher's study records.
- Treat raw PEs as potentially live malware. Use authorized private storage and static processing only. Keep source bytes immutable and use synthetic, redistributable test fixtures. Keep samples, identities, private URLs, credentials, manifests, representations and checkpoints out of Git.
- When contributing code, follow [Commits and pull requests](CONTRIBUTING.md#commits-and-pull-requests) for focused Conventional Commits, PR titles and descriptions.

## Naming

- Python modules, functions and variables use `snake_case`. Classes use `PascalCase`. Name an item for its responsibility, input or output. Use `source_sha256` and `exe_sha256` when both identities are in scope.
- Use the registered dataset ID for CLI arguments and local directory names. Register bucket slugs and source-specific properties in `malweave/data/dataset_specs.py`.
- Use lowercase hyphenated job and run IDs that identify the dataset, operation and scope. Use the same ID in the local job directory and S3 evidence key. Read the [S3 naming conventions](docs/mkdocs/docs/datasets/s3-layout.md#naming-conventions) for canonical paths, filenames and object keys.
- Name notebooks `<order>-<initials>-<topic>.ipynb` and keep them focused on configuration, invocation and presentation.

## Code design and SOLID

- Give each module one responsibility. Keep CLI and notebook entry points thin. Put reusable data behavior in `malweave/data/` with tests in `tests/data/`.
- Extend dataset support through registration and source adapters. Keep archive formats, source labels and ingestion rules at the dataset boundary. Share inventory validation, S3 access, audit scheduling, EXE extraction and export contracts across datasets. Require every adapter to follow the same input, output and failure contract.
- Use one implementation and one owner for a shared rule, schema or default. Extend a stable interface through its existing configuration or adapter. Introduce an interface when it defines a real substitution or test boundary. Prefer composition and small functions with explicit inputs and outputs.
- Use existing names and functions where behavior matches. Keep IO at explicit boundaries and pass storage clients into reusable workers. Keep imports free of side effects. Remove unused paths, helpers and settings when replacing an implementation.
- Use `uv` for dependencies and commands. Keep native tool versions and setup reproducible. Attribute ports and verify behavior against the source implementation.

## Research invariants

- Pin source identity and calculate deterministic representation digests. Report missing, malformed, filtered and failed sources.
- Preserve per-source commands, tool identity, outputs, errors and LIEF extraction ranges. Link evidence by input and output digest. Use durable, resumable state and review coverage, failure counts, runtime and output sizes before full-corpus processing. Preserve evidence files as recorded and identify missing evidence explicitly.
- Freeze source and representation groups before splitting. Fit tokenizers, selectors, resampling and tuning on their allowed partitions. Keep experiment choices in configuration and record the resolved configuration with each run.

## Read before changing

- Dataset scope, artifact names or S3 keys. Read the [dataset catalog](docs/mkdocs/docs/datasets/index.md) and [S3 layout](docs/mkdocs/docs/datasets/s3-layout.md).
- PE audit or extraction. Read [data preparation](docs/mkdocs/docs/workflows/data-preparation.md).
- Training or evaluation policy. Read the [research overview](docs/mkdocs/docs/workflows/research-protocol.md) and the relevant workflow.
- Dependencies or supported runtimes. Read the [environment guide](docs/mkdocs/docs/development/environment.md).

## Verification

Run focused tests and `make check`. For data changes, verify the inventory and schema, source provenance, leakage policy, failure accounting and resume behavior. Keep examples aligned with the CLI and publish operational guidance in the existing workflow guide.
