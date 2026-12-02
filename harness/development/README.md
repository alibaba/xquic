# Development Workflow

Read this workflow in full before planning, inspecting implementation paths,
or editing source, tests, build scripts, validation tooling, or automation.
[CONTRIBUTING.md](../../CONTRIBUTING.md) owns contributor rules.

## Understand

1. Identify the affected modules in the [architecture map](../spec/architecture.md).
   Read the relevant source, callers, public headers, tests, and module docs.
   For wire behavior, read the governing RFC or draft section and the closest
   module contract. Establish current behavior, desired behavior, affected
   boundaries, and the governing source before setting acceptance criteria.
2. For a reported protocol or behavior defect, run the
   [issue-check skill](../skills/issue-check/SKILL.md) against the governing
   RFC or draft and the current tree. Save the full report as
   `issue-check.md` in the [task run](../config/run-state.md#task-runs).
   Implement only after `check_result: true` with the root-cause status and
   blocking evidence recorded. For `not-a-problem`, report the verified
   outcome. For `inconclusive`, gather missing evidence and rerun the check.
3. Write observable acceptance criteria, non-goals, and local changes to
   preserve. For a reported defect, use the report's verified specification,
   implementation comparison, and root-cause analysis. Identify paired unit
   and endpoint coverage or gaps, any broader compatibility or interop
   evidence needed to prove peer-visible behavior, and the validation level.
   Follow the [planning gate](../config/run-state.md#planning-gate) when it applies.

## Implement

1. Fetch the intended base from its configured remote after acceptance and
   before editing. Record the refreshed remote-tracking SHA. Use an isolated
   branch created from that SHA and verify its start commit and
   [task-specific branch pattern](../../CONTRIBUTING.md#working-branch).
   Keep unrelated local changes in their original worktree.
2. Use the [validation coverage contract](validation.md#required-coverage-contract).
   For new endpoint IDs, complete the [allocation and reservation scan](case-ids.md)
   before implementation and repeat it at the required publication stages.
3. For a reported defect, reread `issue-check.md` before editing production
   code. Rerun the check if an applicable claim, specification revision, or
   source path changes during the investigation.
4. Make the smallest change that satisfies acceptance. Follow the
   [coding and documentation rules](coding.md). Re-read the changes and trace
   affected callers and callees. Update the owning contracts when behavior,
   boundaries, commands, public APIs, or maintenance obligations change.

## Verify and deliver

1. Run the applicable [validation gates](validation.md). Preserve actual
   commands and outcome evidence in the task run. Record unrun tests and
   environment blockers.
2. Review staged and unstaged scope. Confirm links and commands resolve and
   generated or temporary artifacts stay out of the diff. Audit acceptance
   against evidence and promote reusable conclusions to the owning documents.
3. Commit the scoped changes according to
   [CONTRIBUTING.md](../../CONTRIBUTING.md#commit-messages). After validation,
   follow the [publication workflow](delivery.md#publication-workflow) unless
   the requester set a local-only stop.
