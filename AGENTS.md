# XQUIC Agent Guide

## Mandatory Preflight

Check the requested base, branch, and Git status. For changes to code, tests,
build, validation, or automation, select `code` and read the
[development workflow](harness/development/README.md) in full before planning
or inspecting implementation paths. Satisfy its requirements, acceptance,
and working-branch gates before editing.

## Sources of Truth

- For features and dependency setup, see [README.md](README.md).
- Use [routing.yml](harness/routing.yml) for task, path, and skill routing.
  Discover with `ruby harness/scripts/context.rb --list` or `--skills`.
  Query with `ruby harness/scripts/context.rb --task <task> --path <path>`.
  Repeat options to combine contexts. Read applicable `read` sections and
  selected skills in full. Consult `references` as needed. Inspect unmatched paths.
- Before editing C, durable comments, or docs, read the
  [coding rules](harness/development/coding.md). Use `docs` for comment-only work
  and read the nearest contract for the text being edited.
- For builds, tests, and acceptance gates, use `scripts/validate.sh` and read
  [validation](harness/development/validation.md). For new endpoint IDs, read
  [case ID allocation](harness/development/case-ids.md) before implementation.
- For module boundary changes, read the [architecture map](harness/spec/architecture.md).
  For wire changes, read the closest module contract and applicable RFC or
  implemented draft section before editing.
- For changes to instructions, routing, skills, or checks, select `harness`
  and read the [harness rules](harness/README.md).
- For long tasks, reviewable plans, or handoff, select `long-task` and read
  [planning and run state](harness/config/run-state.md).
- Use `analysis` for symptoms, `issue-check` for alleged defects, and `issue`
  to draft or submit an issue. Use `ci` for hosted-check failures and
  `pr-comments` for review feedback.
- For PR work, read [delivery](harness/development/delivery.md). Select `git`
  for commits or pushes, `pr` for the PR body or draft, and `pr-review` for
  the published base and head before moving a code PR out of draft.

## Change Rules

- Keep changes scoped to the requested behavior. Preserve unrelated edits,
  staged changes, and untracked files. Leave `third_party/` alone.
- Stop and ask before destructive operations, protected-branch pushes, use of
  required private context, or public protocol changes without a source of truth.
  Never push directly to remote `main` or `master`.
- Add or update happy-path and abnormal-path unit tests for every production
  behavior change. For endpoint-visible behavior, identify matching
  client-to-server coverage and record missing or unrun case evidence as a gap.
- Cite the exact RFC or draft section in a test or nearby implementation
  comment when it materially explains the protocol invariant.
- Run `ruby harness/scripts/check_c_style.rb <base-sha>` for C style
  (4-space indentation, no `//`, 80 columns) and the `third_party/` boundary.
- For harness changes, run the [static and regression checks](harness/README.md#maintain-and-verify).

## Done Evidence

A code change is done when acceptance criteria are met, paired unit tests
and applicable validation pass, endpoint results or gaps are recorded, and
durable docs are current. Required pre-review passes at the published head
with uncommitted local evidence. PR evidence follows the delivery rules.
