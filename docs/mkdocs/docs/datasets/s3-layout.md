# S3 dataset layout

The official MalWeave releases use private buckets in `ap-southeast-1`. Set the
bucket owner's account ID and an AWS profile in the
[private environment](../development/environment.md#dataset-s3-configuration).

| Dataset | CLI ID and local directory | S3 bucket |
| --- | --- | --- |
| RanDS | `rands` | `malweave-rands-<account-id>` |
| VERA | `vera` | `malweave-vera-<account-id>` |
| RawMal-TF | `rawmal` | `malweave-rawmal-tf-<account-id>` |
| Assemblage | `assemblage` | `malweave-assemblage-<account-id>` |

The VERA near-copy worker also recognizes `binary-30k` and `winbindex` as
study inputs, using the respective `malweave-binary-30k-<account-id>` and
`malweave-winbindex-<account-id>` private buckets. The scan plan pins their
EXE manifests alongside the other inputs.

## Release and artifact paths

`dataset.json` is the release receipt. At `raw-verified`, it pins the RAW
inventory and registered metadata by checksum. Each audit table and EXE
manifest is registered when published. Consult the receipt for the artifacts
it verifies. The `verified` release phase requires the EXE manifest and both
audit tables.

| S3 path | Contents |
| --- | --- |
| `dataset.json` | Release scope, verification phase and artifact checksums. |
| `inventory.csv` | One row per source with `sha256`, `s3_key`, byte `size` and `etag`. Some datasets also supply `label`. |
| `representations/raw/<shard>/<source-sha256>` | Original PE bytes keyed by source digest. |
| `representations/exe/<shard>/<exe-sha256>` | Executable-section bytes keyed by representation digest. |
| `representations/exe/manifest.csv` | Source-to-EXE mapping and extraction outcomes. |
| `representations/features/` | RawMal-TF author feature files. |
| `audit/packing.csv` | Reviewed DiE 4.0.0 packing results using 120 seconds per mode. |
| `audit/native-dotnet.csv` | Reviewed runtime and architecture results. |
| `audit/jobs/<job-id>/state.sqlite3` | Per-source job evidence. |
| `metadata/` | Dataset-specific upstream labels and provenance. |
| `experiments/<run-id>/` | RanDS training artifacts managed by the experiment workflow. |

Join audit rows to the inventory on `sha256`. Join EXE rows on `source_sha256`.
A `success` EXE row gives the `exe_key`, `exe_sha256` and `exe_bytes` needed to
stage the representation. Retain source and EXE identities when assigning splits.

## Fully audited dataset

An audited dataset has one inventory-complete table per audit. Keep the
individual SQLite jobs to recover detailed evidence and re-export results.

```text
dataset.json
inventory.csv
metadata/<dataset-specific-files>
representations/raw/<shard>/<source-sha256>
audit/
  packing.csv
  native-dotnet.csv
  jobs/<job-id>/state.sqlite3
```

`packing.csv` contains 11 columns and `native-dotnet.csv` contains 12. Each
table has one row per source in `inventory.csv`. Publication registers its
checksum in `dataset.json`. EXE preparation adds
`representations/exe/manifest.csv` and the EXE objects to the same bucket.

## Local layout

`dataset-storage fetch` verifies and stages requested artifacts under
`data/interim/<dataset>/`, preserving their S3-relative names. Audit and EXE jobs
write state and exports to `data/processed/audit/jobs/<job-id>/`. Review
full-dataset audit CSVs under `data/processed/audit/releases/<dataset>/`. The
[data preparation guide](../workflows/data-preparation.md) shows how to fetch
artifacts, run jobs and publish SQLite evidence.

## Naming conventions

- Use the registered CLI ID for the dataset directory and the bucket name above for remote storage.
- Use the first two characters of a lowercase SHA-256 as the shard. Use the complete digest with no extension as the object name. RAW uses the source digest. EXE uses the derived digest.
- Use lowercase hyphenated IDs such as `vera-die-full-20261130` and `rands-native-pilot-20261130`. Include the dataset, operation and scope. Use one ID for the local job directory and its S3 evidence key.
- Resume with the same job ID and identical inputs and settings. Use a distinct ID for a different inventory, selection, scanner or timeout.
- Use the artifact filenames in the table. Preserve the upstream names of label and metadata files where the dataset card specifies them.
