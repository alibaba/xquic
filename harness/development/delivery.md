# Pull Request Evidence

See the [development workflow](README.md) for related
architecture and validation contracts. When PR body or state handling is the
active task, use the
[`xquic-pr-formatting` skill](../skills/xquic-pr-formatting/SKILL.md).
Start from the repository
[pull-request template](../../.github/pull_request_template.md).

Keep the pull request body short enough to scan. It contains only the changed
mechanism, concise validation cases, and the aggregate contribution gate.
Detailed commands, logs, test function names, and reservation snapshots remain
in code, CI, or ignored local validation artifacts.

When a code push changes the published pull-request head, update the concise
body with the [`xquic-pr-formatting` skill](../skills/xquic-pr-formatting/SKILL.md)
before review-state movement. The mechanism, validation cases, and aggregate
gate must describe the current base-to-head diff and current validation
evidence.

## Pull Request Title

Use exactly one title shape:

```text
[<change-id>] Fix #<issue-number>: <concise English summary>
[<change-id>]: <concise English summary>
```

Use the first shape when the pull request closes an issue and the second when
no issue is being closed. `<change-id>` is one `CONTRIBUTING.md` change marker:
`+`, `-`, `=`, or `~`. Write one concise English sentence that describes the
core change. Do not add alternative prefixes such as `WIP`, `Feat`, or `fix`;
draft state belongs in GitHub metadata. An issue-closing title does not replace
the exact standalone `Fixes: #<number>` line in the body.

## CONTRIBUTING.md Compliance

The repository [contribution guide](../../CONTRIBUTING.md) remains the
authoritative contribution contract. Check every requirement before review:

- the branch uses the documented pattern for its task type: `dev/` for a new
  feature, `fix/` for a bug fix, `perf/` for a performance optimization or
  other enhancement, or `doc/` for documentation;
- every commit header follows `[<type>]: <subject>` with an allowed `+`, `-`,
  `=`, or `~` type;
- the pull request title uses the canonical change marker, issue linkage when
  applicable, and an English description;
- the contributor has signed or will complete the CLA before merge;
- the change follows the Nginx-derived XQUIC code style;
- the complete local unit suite and accepted relevant tests pass;
- required continuous-integration checks pass before merge;
- the branch is rebased on its current base, and review-fix commits are
  squashed before merge; and
- an issue-closing pull request contains the exact `Fixes: #<number>` line.

Documentation-only changes follow the same review process. They may use the
documented runtime-test exemption, but must provide their applicable link,
format, and command-syntax evidence.

Do not copy this internal checklist into the pull request. Publish only:

- `Overall: Passed` when every item passes, otherwise `Pending` or
  `Not passed`;
- `Local regression: Complete` when the accepted local gate passes, otherwise
  list only incomplete, failed, or missing case evidence concisely;
- `CI: Complete` when all required checks pass, otherwise list only pending or
  failed checks.

## Mechanism

Explain the behavioral or project mechanism being changed and why the new
mechanism is correct. Avoid a file-by-file change inventory. For QUIC, HTTP/3,
QPACK, or MoQ behavior, cite the exact RFC or draft section number beside the
mechanism. For non-protocol work, state that no RFC applies.

When the pull request closes an issue, retain the exact standalone
`Fixes: #<number>` line required by `CONTRIBUTING.md`.

## Validation Cases

The accepted validation gate remains mandatory. Its local record retains exact
commands, the CUnit `Total/Ran/Passed/Failed` summary, unit-test names,
executed case names when available, gaps, logs, and reservation snapshots. Do
not copy those details into the pull request.

In the pull request, describe executed client-to-server coverage with one line
per case:

```text
<case ID> — <concise behavior proved by the case>
```

Include the happy path and abnormal path when they were executed. Do not
include commands, unit-test function names, `case_print_result` names, logs,
namespace ranges, tested commit SHA, or successful reservation-scan details.
Those are discoverable in the change and its validation artifacts.

If runtime cases do not apply, state the reason in one line. For a failed local
gate, list only each failing case ID and its concise behavior under
`Local regression`; use a short suite-level description when the failure has
no client-to-server case ID.

## Case-ID Coordination

New case IDs must still pass the allocation and open-PR reservation procedure
in the [case ID registry](case-ids.md#client-to-server-case-id-namespace).
Keep its detailed snapshots out of a passing PR body. A conflict makes local
regression incomplete and must be named concisely as a blocker.

Apply the [case ID publication scan](case-ids.md) before advancing a
new-case PR or a case-ID-changing draft.

## Publication Workflow

When the local gate passes, use the
[`git` route](../skills/xquic-safe-push/SKILL.md) to push the scoped branch and
the [`pr` route](../skills/xquic-pr-formatting/SKILL.md) to create a draft or
update the existing PR. An explicit local-only stop ends work before
publication. Resolve push-target ambiguity and apply the root confirmation
rules before pushing.

Verify the published result after every submission or update. Fetch the PR
and check its number, URL, base and head SHAs, title, body and line breaks,
applicable issue/RFC linkage, aggregate gate, and review state. Rerun PR
formatting after any published head change. Follow the case-ID scan and
published-head pre-review gates before advancing a code PR to review.

## Aggregate Gate

Use exactly one aggregate `CONTRIBUTING.md` section. Mark local regression and
CI `Complete` when they pass. If either has not run, is pending, or failed,
state that status and list only the incomplete checks or concise failed cases.
Mark `Overall: Passed` only when the complete internal contribution checklist,
accepted local regression, CI, and case-ID coordination all pass. Do not expand the
internal checklist into additional PR fields.

Submit a new code PR as draft after local validation. Before moving it out of
draft, run the
[`xquic-pr-pre-review` skill](../skills/xquic-pr-pre-review/SKILL.md) against
the published PR's exact base and head. Require `pre_review_result: true` from
all five sections before ready-for-review state. Keep the report and abnormal
cases in the [local review directory](../config/run-state.md#pr-pre-review).
The review directory is a gate
input and a reusable input to the next iteration; do not copy it into the
concise PR body. A changed published head invalidates the report, and retained
cases must be rerun against the new head. The PR body must also be refreshed
for that head before the PR moves forward.

## Scope Rules

- Do not mix harness construction with unrelated product fixes unless the
  harness change is required to validate the fix.
- Do not add issue-specific build directories, targets, options, or CI jobs.
- Keep generated and diagnostic artifacts out of source control unless they
  are stable, intentionally reviewable deliverables.
- A failure discovered during validation is fixed before the pull request is
  presented as ready.
- Keep a production code pull request in draft while required unit coverage is
  missing, the complete local unit suite fails, or accepted targeted case
  evidence fails.
- Keep the later-numbered pull request in draft while it duplicates a case ID
  reserved by another open pull request.
- Do not turn the PR body into a validation log; preserve detailed evidence in
  its source artifact and publish the concise aggregate.
