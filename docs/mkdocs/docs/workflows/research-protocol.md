# Research overview

The study records hold research questions, hypotheses, approved datasets,
cohorts, model settings and publication decisions. This repository defines the
implementation and operating procedures.

The study design considers comparing prefix and full EXE inputs with a released
Mini BiMamba checkpoint, a smaller Tiny student and knowledge distillation.
Model sizing, splits and profiling gates belong to the study records. Use the
published RAW releases and generated audit evidence to define eligible inputs.

| Task | Guide |
| --- | --- |
| Verify release scope, labels and source provenance | [Official dataset catalog](../datasets/index.md) |
| Stage data and run audits or EXE extraction | [Data preparation](data-preparation.md) |
| Run the available checkpoint and MalConvGCT protocols | [LMLM checkpoint and MalConvGCT workflows](lmlm-checkpoints.md) |
| Train a supervised EXE baseline from random weights | [RanDS EXE scratch training](rands-scratch.md) |
| Inspect the code boundaries and extension points | [Project structure](../project-structure.md) |

Pin the release, preprocessing identity and split before training. Save the
resolved configuration, checkpoints, resource measurements and predictions in
the private run directory.
