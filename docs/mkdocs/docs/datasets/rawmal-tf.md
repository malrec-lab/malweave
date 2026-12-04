# RawMal-TF

The official MalWeave RawMal-TF release contains **78,934 unique PE sources**
in `malweave-rawmal-tf-<account-id>`. The local dataset ID is `rawmal`.

The author sample archives contain 152,494 type and 44,607 family occurrences,
representing 188,951 distinct SHA-256 digests. The MalWeave RAW scope admits PE
files with a valid signature at the declared header offset. The other 110,017
digests comprise 92,284 PDFs, 10,820 HTML files, 1,569 ELFs and 5,344 files with
no valid PE signature at that offset.

| S3 artifact | Contents |
| --- | --- |
| `inventory.csv` | One row per retained PE source. |
| `metadata/labels/rawmal-task-labels.csv` | Type and family labels for the PE sources. The `branch` is `family` when a source appears in the family archive and `type` otherwise. |
| `metadata/samples.csv` and `metadata/ingestion.sqlite` | Acquisition provenance across the author archives. Use the inventory to identify the admitted PE sources. |
| `representations/features/type/` and `representations/features/family/` | 98 type and 119 family JSONL files. |

Fetch `inventory` and `rawmal-labels` with
[`dataset-storage fetch`](../workflows/data-preparation.md#download-a-published-inventory).
Pass the label CSV to the packing runner for type and family evidence. Follow
the study protocol when assigning data splits.

[Author repository](https://github.com/CS-and-AI/RawMal-TF) · [Paper](https://arxiv.org/abs/2506.23909)
