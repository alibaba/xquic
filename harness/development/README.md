# Development Workflow

Use this workflow for the development preflight in `AGENTS.md`.

## Understand

1. Identify the affected modules from the path route. For a shared path or a
   boundary change, read the [architecture map](../spec/architecture.md).
   Read the relevant source, callers, public headers, tests, and module docs.
   Establish current behavior, desired behavior, affected boundaries, and the
   governing source before setting acceptance criteria.
2. For a reported protocol or behavior defect, run the
   [issue-check skill](../skills/issue-check/SKILL.md) and keep its complete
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

## Working Branch

Fetch the intended base from its configured remote after acceptance and
before editing. Record the refreshed remote-tracking SHA. Use an isolated
branch created from that SHA and verify its start commit. Keep unrelated
local changes in their original worktree. Name the branch for the task:

- `dev/<feature>` for a new feature.
- `fix/<function-or-module>` for a bug fix.
- `perf/<optimization>` for a performance optimization or other enhancement.
- `doc/<documentation>` for documentation.

## Implement

1. Use the [validation coverage contract](validation.md#required-coverage-contract).
   For new endpoint IDs, complete the [allocation and reservation scan](case-ids.md#client-to-server-case-id-namespace)
   before implementation.
2. For a reported defect, reread `issue-check.md` before editing production
   code. Rerun the check if an applicable claim, specification revision, or
   source path changes during the investigation.
3. Make the smallest change that satisfies acceptance. Follow the
   [coding and documentation rules](coding.md). Re-read the changes and trace
   affected callers and callees. Update the owning contracts when behavior,
   boundaries, commands, public APIs, or maintenance obligations change.

## Verify and deliver

1. Run the [C style and vendor check](coding.md#static-check) against the
   recorded base and the applicable [validation gates](validation.md).
   Preserve actual commands and outcome evidence in the task run. Record
   unrun tests and environment blockers.
2. Review staged and unstaged scope. Confirm links and commands resolve and
   generated or temporary artifacts stay out of the diff. Audit acceptance
   against evidence and promote reusable conclusions to the owning documents.
3. Commit the scoped changes using the [commit format](#commit-messages).
   After validation, follow the [publication workflow](delivery.md#publication-workflow)
   unless the requester set a local-only stop.

## Commit Messages

Use the header `[<type>]: <subject>`. Use `+` for new functionality, `-` for
removal, `=` for behavior-preserving changes, and `~` for changed behavior.
Separate the header, body, and footer with blank lines when present.
