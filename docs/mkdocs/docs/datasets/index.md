# Official MalWeave datasets

MalWeave publishes four verified Windows PE datasets in private S3 buckets. The
`dataset.json` receipt and `inventory.csv` in each bucket identify its official
release. Staging, audit and extraction jobs use these artifacts.

| Dataset | CLI ID | RAW PE sources | Scope |
| --- | --- | ---: | --- |
| [RanDS](rands.md) | `rands` | 215,404 | Ransomware and benign PEs with original metadata. |
| [VERA](vera.md) | `vera` | 38,282 | Ransomware PEs, archive states and author labels. |
| [RawMal-TF](rawmal-tf.md) | `rawmal` | 78,934 | Malware PEs with type and family metadata. |
| [Assemblage](assemblage.md) | `assemblage` | 86,593 | PEs built from open-source projects with build provenance. |

The [S3 layout](s3-layout.md) defines object names and publication phases.
[Data preparation](../workflows/data-preparation.md) covers staging, native/.NET,
packing and executable-section extraction. Use the dataset cards for source
scope, labels and access terms.
