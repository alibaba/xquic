# XQUIC Agent Guide

## Mandatory Preflight

Check the requested base, branch, and Git status. For changes to code, tests,
build, validation, or automation, select `code` and read the
[development workflow](harness/development/README.md) in full before planning
or inspecting implementation paths. Satisfy its requirements, acceptance,
and working-branch gates before editing.

## Sources of Truth

- [README.md](README.md) covers project features and dependency setup.
- [harness/README.md](harness/README.md) indexes repository agent guidance.
- [harness/routing.yml](harness/routing.yml) defines task, path, and skill routing.
  Discover with `ruby harness/scripts/context.rb --list` or `--skills`.
  Query with `ruby harness/scripts/context.rb --task <task> --path <path>`.
  Repeat options to combine contexts. Read applicable `read` sections and
  selected skills in full. Consult `references` as needed. Inspect unmatched paths.
- [harness/development/](harness/development/) owns [coding rules](harness/development/coding.md),
  [validation](harness/development/validation.md) via `scripts/validate.sh`,
  [case ID allocation](harness/development/case-ids.md), and [delivery](harness/development/delivery.md).
- [harness/spec/](harness/spec/) owns module contracts and the [architecture map](harness/spec/architecture.md).
- [harness/skills/](harness/skills/) owns the task procedures registered in routing.
- [harness/config/](harness/config/) owns configuration and [planning and run state](harness/config/run-state.md).
- [harness/decisions/](harness/decisions/) records accepted design rationale.

## Change Rules

- Keep changes scoped to the requested behavior. Preserve unrelated edits,
  staged changes, and untracked files.
- Stop and ask before destructive operations, protected-branch pushes, use of
  required private context, or public protocol changes without a source of truth.
  Never push directly to remote `main` or `master`.
- Read the coding rules before editing C or documentation. For comment-only work,
  use `docs` and read the nearest contract. Follow case ID allocation before
  adding endpoint IDs.
- Read the owning contract before changing module boundaries or wire behavior.
  Read the architecture map for boundary changes and the exact RFC or implemented
  draft section for wire changes.
- Add or update happy-path and abnormal-path unit tests for every production
  behavior change. For endpoint-visible behavior, identify matching
  client-to-server coverage and record missing or unrun case evidence as a gap.
- Cite the exact RFC or draft section in a test or nearby implementation
  comment when it materially explains the protocol invariant.
- For code or test changes, inspect the owning Harness content through the path
  routes and applicable `update_when` entries. Update affected contracts, routing,
  guidance, and validation in the same change.
- Run `ruby harness/scripts/check_c_style.rb <base-sha>` for incremental C
  style and vendor validation.
- Run the [static and regression checks](harness/README.md#maintain-and-verify)
  before delivering code, test, or Harness changes.

## Done Evidence

A code change is done when acceptance criteria are met, paired unit tests
and applicable validation pass, endpoint results or gaps are recorded, and
durable docs are current. Required pre-review passes at the published head
with uncommitted local evidence. PR evidence follows the delivery rules.
