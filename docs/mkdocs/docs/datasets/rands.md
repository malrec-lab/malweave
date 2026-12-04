# RanDS

The official MalWeave RanDS release contains **215,404 Windows PE sources** from
the upstream `2026-09-02` RAW snapshot. The original PE bytes, source inventory
and metadata are published in `malweave-rands-<account-id>`.

| Class | RAW PEs | Upstream metadata rows |
| --- | ---: | ---: |
| Benign | 110,788 | 127,141 |
| Ransomware | 104,616 | 110,546 |

The RAW inventory covers the `.exe` and `.dll` payloads available in the bulk
archive. Metadata-only records account for 16,353 benign and 5,930 ransomware
rows. The original metadata provides SHA-256, architecture, extension, size,
first-submission year and packing fields. Ransomware metadata supplies family
labels. The inventory labels identify the two source classes.

| S3 artifact | Contents |
| --- | --- |
| `inventory.csv` | RAW source identities, class labels, byte sizes and ETags. |
| `metadata/Benign.csv` | Original benign metadata. |
| `metadata/Ransomware.csv` | Original ransomware metadata. |

The `Ransomware.csv` header lists `Family, Packed, Entropy`. Row values use the
order `Packed, Entropy, Family`. Use the MalWeave loader to validate and normalize
this layout. Treat upstream architecture and packing fields as source metadata.
The PE audit records its own architecture and runtime evidence.

Use the [RanDS staging commands](../workflows/data-preparation.md#stage-rands)
to fetch the official inventory and metadata. Run packing, native/.NET and EXE
extraction with the shared CLI. The [RAW import guide](../workflows/data-preparation.md#import-the-official-rands-raw-archive)
reproduces release acquisition from the upstream archive.

RanDS distributes live samples for research. Keep the RAW archive and all
samples in authorized private storage and treat each file as data for static
analysis. Consult the upstream access terms before working with samples.

[RanDS home and citation](https://ran-ds.com/home) · [RAW archive](https://drive.google.com/file/d/19vfAgm5AnXA5BsMqERnof4iyJuJ2S5SJ/view) · [Upstream feature releases](https://ran-ds.com/features)
