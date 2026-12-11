# Pull Request Evidence

Use the repository [pull-request template](../../.github/pull_request_template.md)
for new and updated pull requests. The body contains the changed mechanism,
concise validation cases, and the aggregate contribution gate.

## Pull Request Title

Use exactly one title shape:

```text
[<change-id>] Fix #<issue-number>: <concise English summary>
[<change-id>]: <concise English summary>
```

Use the first shape when the pull request closes an issue and the second when
no issue is being closed. Use one contribution change marker (`+`, `-`,
`=`, or `~`) and one concise English sentence describing the core change.
Use GitHub metadata for draft state.

The [Lint workflow](../../.github/workflows/lint.yml) checks the title shape
and, for an issue-closing title, the body's `Fixes:` line for its issue. Run
the same check with the title and a file that holds the body:

```bash check
ruby harness/scripts/check_pr_title.rb "$pr_title" "$pr_body_file"
```

## Contribution Gates

Before review, verify the [branch pattern](README.md#working-branch),
[commit format](README.md#commit-messages), [C style](coding.md#c-style),
issue linkage, CLA, rebase and squash state, and required checks. Review
documentation changes through the same PR process. Apply the
[local pre-PR gate](validation.md#mandatory-local-pre-pr-gate)
for production code or the [document checks](validation.md#required-coverage-contract)
for documentation-only work. Publish the [aggregate result](#aggregate-gate).

Before merge, confirm the [CLA](https://cla-assistant.io/alibaba/xquic) for
non-trivial contributions and that required CI checks passed. Rebase on the
current base when it has advanced. Squash fixup, typo, merge, and rebase
commits into cohesive changes with clear commit messages.

## Mechanism

Explain what changes and why the mechanism is correct. For protocol changes,
cite the exact RFC or implemented draft section beside the mechanism. State
that no RFC applies to other changes. For an issue-closing PR, include the
standalone `Fixes: #<number>` line.

## Validation Cases

Use one line per executed client-to-server case, including happy and abnormal
paths when both were executed:

```text
<case ID> — <concise behavior proved by the case>
```

If runtime cases do not apply, give the reason in one line. Under
`Local regression`, describe each failed or missing case concisely, or use a
short suite-level description when there is no endpoint case ID. Keep commands,
test function names, `case_print_result` names, logs, namespace ranges, tested
SHAs, and successful reservation scans with the underlying evidence.

## Publication Workflow

When the local gate passes, select `git` to push the scoped branch and `pr`
to create a draft or update the existing PR. Keep follow-up updates in draft
until the active task is to move a validated head toward review. An explicit
local-only stop ends work before publication.

Follow the [case ID registry](case-ids.md#client-to-server-case-id-namespace)
through publication for new or changed case IDs.

Verify the published number, URL, base and head SHAs, title, body and line
breaks, applicable issue and RFC linkage, aggregate gate, and review state
after each submission or update. Refresh the mechanism, validation cases, and
aggregate results for the current base-to-head diff after a published head
changes.

## Aggregate Gate

Use one aggregate `CONTRIBUTING.md` section:

- `Overall: Passed` when the contribution checklist, local regression, CI, and
  any case-ID coordination pass. Use `Pending` for incomplete evidence and
  `Not passed` for a failed gate.
- `Local regression: Complete` when the applicable local gate passes.
  Otherwise name only incomplete, failed, or missing test evidence.
- `CI: Complete` when required checks pass. Otherwise name only pending or
  failed checks.

Move a code PR out of draft only after the [final code review](../skills/xquic-pr-pre-review/SKILL.md)
passes. Select it with `--task pr-review`.

## Scope Rules

- Keep harness work and unrelated product fixes in separate changes. A
  product change can include harness work needed to validate that change.
- Keep generated and diagnostic artifacts out of source control unless they
  are stable, intentionally reviewable deliverables.
