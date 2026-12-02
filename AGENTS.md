# XQUIC Agent Guide

XQUIC implements QUIC, HTTP/3, WebTransport, and MoQ in C. Check the
requested base, branch, and Git status first.

## Development constraints

- For changes to code, tests, build, validation, or automation, select `code`
  and read the [development workflow](harness/development/README.md) in full
  before planning, inspecting implementation paths, or editing.
  Complete its requirements, acceptance, and branch gates before editing.
- Keep changes within the requested scope. Preserve unrelated edits, staged
  changes, and untracked files. Leave vendored content in `third_party/` alone.
- Stop and ask before a destructive operation, pushing to a protected branch,
  relying on private context, or changing public protocol behavior without
  an authoritative source. For wire changes, read the closest module contract
  and governing RFC or draft before editing.
- Before code or PR work, read [CONTRIBUTING.md](CONTRIBUTING.md). Read the
  [coding rules](harness/development/coding.md) for source, comments, or docs,
  the [validation rules](harness/development/validation.md) for tests or build,
  and the [delivery rules](harness/development/delivery.md) for PR work.
- For feature availability or dependency setup, see [README.md](README.md).

## Select context

1. Run `ruby harness/scripts/context.rb --list` to find the task trigger.
2. Run `ruby harness/scripts/context.rb --task <task> --path <path>`.
   Repeat either option for combined tasks or several known paths. For a
   symptom, start with the task and query again after locating files.
3. Read the applicable sections of every returned `read` document and the
   complete selected skills. Follow links when their stated condition applies.
   Choose from `references` based on the behavior at issue. Inspect source for
   unmatched paths.

Select `docs` for comment-only work and read the closest owning contract for
the edited text. Use `analysis` for behavior questions, `test` for validation,
and `ci` for GitHub check failures. Use `issue-check` to verify an alleged
defect and `issue` to draft or submit an issue.

## Maintain and finish

- Select `harness` when changing routing, skills, or agent instructions.
  The [harness index](harness/README.md) explains their ownership.
- Select `long-task` for long-running, cross-module, or design-review work,
  or when plans, evidence, or handoff must survive a context change.
- Verify harness changes with `bash harness/scripts/xqc_harness_check.sh`.
  Select `git` for commit and publication rules, and the applicable PR task
  for a published change. Select `pr-review` for the exact published head
  before moving a code PR out of draft.
