# Onboarding a research task

Define the input, output and research question. Use the
[research overview](workflows/research-protocol.md) to locate the applicable
workflow and approvals.

| Task | Responsibility |
| --- | --- |
| Data preparation | Verify the official release, preserve source identity, and generate representations and evidence. |
| Component | Implement a reusable model, adapter, loss, metric or utility with a focused interface. |
| Experiment | Combine prepared data and components with an explicit cohort, split, configuration and evaluation policy. |

1. Read the repository's `AGENTS.md` and the relevant dataset card or workflow.
2. Define input, output and the failure conditions the runner must record.
3. Put reusable behavior in the package. Use [project structure](project-structure.md) to locate the module responsible for the work.
4. Freeze groups and splits before fitting any vocabulary, feature policy or tuning settings. Save the resolved configuration with the private run.
5. Run focused synthetic checks and `make check`. Keep maintained instructions with the workflow and record results with the run.
