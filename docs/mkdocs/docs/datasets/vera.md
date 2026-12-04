# VERA

The official MalWeave VERA release contains **38,282 unique ransomware PEs** in
`malweave-vera-<account-id>`. It uses the `Binary Files/` entries and `Labels/`
CSVs from the VERA ZIP at Zenodo record 17904705.

| Upstream ZIP scope | Release contents |
| --- | --- |
| `Binary Files/` | 38,285 archive occurrences represented by 38,282 RAW objects. |
| `Labels/` | `Family_Consensus_Labels.csv`, `Final_Family_Labels.csv` and `vera_labels.csv` under `metadata/labels/`. |
| `Analysis/` and `Code/` | Outside the published PE and label scope. |

The inventory `label` comes from the archive folders. It records 15,445 `active`
and 22,837 `latent` sources. The three digests present in both folders use
`latent` in the inventory. `metadata/raw-occurrences.csv.gz` records every
occurrence and its folder state.

The author classification in `metadata/labels/vera_labels.csv` is a separate
label source. It assigns 313 archive-latent sources to Active and eight to
Failed Analysis. Use the study's stated label source when building a cohort.

Fetch `inventory`, `vera-occurrences` and `vera-classification` with
[`dataset-storage fetch`](../workflows/data-preparation.md#download-a-published-inventory).
`malweave data vera-labels --archive /path/to/VERA-Dataset.zip --profile malweave-worker`
verifies and publishes the archive-state mapping from the official ZIP.

[VERA release and citation](https://doi.org/10.5281/zenodo.17904705)
