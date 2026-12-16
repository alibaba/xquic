# Development Gates

These requirements apply to code, tests, builds, validation, and automation
changes alongside the [repository change rules](../../AGENTS.md#change-rules).

## Acceptance

Before implementation, record observable acceptance criteria, non-goals,
and local changes to preserve. Ground them in the current and intended behavior,
affected boundaries, and governing sources. Use the path routes and check the
relevant code, callers, public headers, tests, and contracts. Use the
[architecture map](../spec/architecture.md) to find owners of shared paths.
Identify the applicable [coverage and validation](validation.md), including
compatibility or interoperability evidence needed to prove peer-visible behavior.
Follow the [planning gate](../config/run-state.md#planning-gate) when it applies.

## Reported Defects

Before changing production code for a reported protocol or behavior defect,
require the [issue check](../skills/issue-check/SKILL.md) to return
`check_result: true` with the root-cause status and blocking evidence recorded.
Keep its complete `issue-check.md` in the [task run](../config/run-state.md#task-runs)
and use its verified specification, implementation comparison, and root-cause
analysis for acceptance. Reread the report before editing. Rerun the issue
check if an applicable claim, specification revision, or source path changes.
For `not-a-problem`, report the verified outcome. For `inconclusive`, gather
the missing evidence and rerun the check before implementing a fix.

## Working Branch

Before editing, verify the working branch and its start commit against the
intended base. When creating a working branch, fetch the base from its
configured remote, record the refreshed remote-tracking SHA, and create the
isolated branch from that SHA. Keep unrelated local changes in their original
worktree. Name a new branch for the task.

- `dev/<feature>` for a new feature.
- `fix/<function-or-module>` for a bug fix.
- `perf/<optimization>` for a performance optimization or other enhancement.
- `doc/<documentation>` for documentation.

## Delivery

Before delivery, review the diff and affected callers and callees against
acceptance. Check that links and commands resolve. Apply the [change scope and
artifact rules](delivery.md#scope-rules) to the staged and unstaged diff and the
[evidence requirements](../config/run-state.md#close-and-retain) to task records.
For publication, apply the [PR gates](delivery.md#contribution-gates) and
[publication requirements](delivery.md#publication-workflow).

## Commit Messages

Use the header `[<type>]: <subject>`. Use `+` for new functionality, `-` for
removal, `=` for behavior-preserving changes, and `~` for changed behavior.
Separate the header, body, and footer with blank lines when present.

Run the same check as PR CI with the PR's base SHA, head SHA, and head branch.
The check validates the branch name and the non-merge commits introduced by
this PR.

```bash check
ruby harness/scripts/check_change_range.rb "$base_sha" "$head_sha" "$head_branch"
```
