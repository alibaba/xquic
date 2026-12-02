# Development Workflow

Read this workflow before implementing code, tests, build, or validation
changes. [CONTRIBUTING.md](../../CONTRIBUTING.md) owns contributor rules.

## Understand

1. Inspect the requested base, affected boundaries, callers, source, and tests.
2. For a reported protocol or behavior defect, run the
   [issue-check skill](../skills/issue-check/SKILL.md) against the governing
   RFC or draft and the current tree. Save the full report as
   `issue-check.md` in the [task run](../config/run-state.md#task-runs).
   Implement only after `check_result: true`. For `not-a-problem`, report
   the verified outcome. For `inconclusive`, gather missing evidence.
3. Write observable acceptance criteria and non-goals. Use the
   [run-state contract](../config/run-state.md) for long or cross-module work.
   Capture proposed behavior, design, tasks, and requirement changes before
   implementation, with enough detail for review.

## Implement

1. Refresh the intended base and create an isolated branch in the
   [appropriate branch pattern](../../CONTRIBUTING.md#working-branch).
2. Use the [validation coverage contract](validation.md#required-coverage-contract).
   For new endpoint IDs, complete the [allocation and reservation scan](case-ids.md)
   before implementation and repeat it at the required publication stages.
3. Follow the [coding and documentation rules](coding.md). Trace relevant
   callers and update the owning contracts when behavior or boundaries change.

## Verify and deliver

1. Run the applicable [validation gates](validation.md). Preserve actual
   commands and outcome evidence in the task run. Record unrun tests and
   environment blockers.
2. Review staged and unstaged scope. Check that generated artifacts stay out
   of the diff. Commit scoped changes according to
   [CONTRIBUTING.md](../../CONTRIBUTING.md#commit-messages).
3. Audit task acceptance, promote reusable conclusions, and prepare
   the [delivery evidence](delivery.md). Follow its draft, formatting, and
   published-head review gates for PR work. An explicit local-only stop
   ends the task before publication.
