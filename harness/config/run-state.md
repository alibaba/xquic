# Local Harness State

Keep task and review materials under the repository's ignored
`.ai-context/harness/` directory. Use the same task or review directory
across resumptions in a worktree. Transfer its needed evidence before
removing that worktree.

## Task runs

Use `.ai-context/harness/runs/<task-id>/`. Create only the files needed:

| File | Content |
| --- | --- |
| `task.md` | Objective, acceptance, non-goals, base SHA, branch, and worktree |
| `plan.md` | Proposed behavior, design, and acceptance checklist |
| `issue-check.md` | Complete finding and gate for a reported defect |
| `progress.md` | Verified steps, source findings, decisions, and next action |
| `commands.log` | Commands, working directory, output paths, and exit status |
| `failures.md` | First failure, hypotheses, checks, and verified cause |
| `handoff.md` | Git state, active process handles, constraints, and next step |
| `evidence.md` | Acceptance-to-result links, gaps, and retention decisions |

Update progress when evidence changes. Before a pause, write the next action
and live session handles. On resume, verify Git, files, and process state.
Check existing handles before starting commands again. Mark blocked work
incomplete and retain its evidence.

`build/` holds compiler and test-runtime artifacts. Reference raw outputs
from the run directory. Copy only the files needed for reproduction,
handoff, or review after a build cleanup. The build and endpoint runners
keep their native output paths.

## PR pre-review

Use `.ai-context/harness/reviews/pr-<number>/`. Keep
`pr-review-<number>.md` with reviewer fixtures, abnormal-case source
snapshots, and their evidence. Follow the
[delivery gate](../development/delivery.md#aggregate-gate) to bind the
report to the published head and rerun retained cases after the head changes.
Run any resulting compilation and endpoint execution in the normal build
and test directories.

## Close and retain

Audit each acceptance criterion against current source or observed results.
Promote verified reusable behavior to its owning spec, workflow guidance
to its development document or skill, and durable rationale to decisions.
Resolve links and dependencies before retiring task records. Keep open,
blocked, dependency-linked work and the only copies of unresolved failures
or required review evidence. Before cleanup, verify terminal state and
retention conditions, record the disposition, and confirm the exact cleanup
scope with the requester unless already authorized. Keep the audit outside
the removed directory.
