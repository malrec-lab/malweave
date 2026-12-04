# Assemblage Windows PE

The official MalWeave Assemblage release contains **86,593 unique RAW PEs** in
`malweave-assemblage-<account-id>`. It uses the GitHub Windows PE distribution
at upstream revision `19a8f947f5a04d03edea78e61790226b55f92ac2`.

| Upstream artifact | MalWeave scope |
| --- | --- |
| `binaries.tar.xz` | 77,162 EXE and 11,278 DLL occurrences. Content deduplication yields 86,593 RAW PE objects. |
| Program Database files | 167,624 PDB occurrences representing 167,575 digests, outside the PE inventory. |
| `winpe.sqlite.tar.xz` | Upstream database at `metadata/winpe.sqlite.tar.xz`. |
| Archive import checkpoints | Four SQLite evidence files under `audit/jobs/`, with archive paths and verified digests. |

The inventory includes eight x86-64 PE sources identified by checking headers
across the archive. Use the upstream database and the archived source paths to
link PEs to projects and build settings. Group builds by project for a
project-disjoint split. The inventory records source identities and has no
malware verdict.

Fetch the official inventory using
[`dataset-storage fetch`](../workflows/data-preparation.md#download-a-published-inventory).

[Upstream file listing](https://huggingface.co/datasets/changliu8541/Assemblage_PE/tree/19a8f947f5a04d03edea78e61790226b55f92ac2) · [Dataset access](https://assemblagedocs.readthedocs.io/en/latest/dataset.html) · [Paper](https://arxiv.org/abs/2405.03991)
