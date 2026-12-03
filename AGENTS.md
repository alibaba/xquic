# XQUIC Agent Guide

## Mandatory Preflight

Before editing, verify the requested base, branch, and Git status. Select context with
`ruby harness/scripts/context.rb --task <task>`. Add `--path <path>` for known paths
and repeat flags as needed. Discover tasks with `--list` and skills with `--skills`.
Read applicable entries in `read` and resolve unmatched paths to their owners. See [context fields](harness/README.md#select-context).

## Project Structure

- `include/xquic/` and `include/moq/` expose public APIs.
- `src/` contains QUIC transport, TLS, HTTP/3, QPACK, WebTransport, and shared code.
- `moq/` contains optional MoQ and MoQT implementations and media codecs.
- `tests/unittest/` holds unit tests. [tests/case_test/](tests/case_test/README.md) holds endpoint runners.
- `demo/`, `mini/`, and `interop/` hold examples and interoperability tooling.
- `CMakeLists.txt` and `cmake/` define builds. `scripts/` holds CLI entry points.
- `docs/` holds API and project documentation.

## Sources of Truth

- [README.md](README.md) covers project features and dependency setup.
- [harness/README.md](harness/README.md) indexes repository agent guidance.
- [harness/routing.yml](harness/routing.yml) defines task, path, skill, and validation routing.
- [harness/development/](harness/development/) owns shared development, validation, and delivery rules.
- [harness/spec/](harness/spec/) owns architecture and module contracts.
- [harness/skills/](harness/skills/) owns the task procedures registered in routing.
- [harness/config/](harness/config/) owns configuration and [planning and run state](harness/config/run-state.md).
- [harness/decisions/](harness/decisions/) records accepted design rationale.
- [harness/scripts/](harness/scripts/) implements context selection and checks.

## Change Rules

- Keep changes scoped to the requested behavior. Preserve unrelated edits, staged changes, and untracked files.
- Stop and ask before destructive operations, protected-branch pushes, use of required private context, or public protocol changes without a source of truth.
  Never push directly to remote `main` or `master`.
- Apply the [development gates](harness/development/README.md) to code, test, build, validation, and automation changes.
- Before editing code, query the affected paths and read the applicable Harness documents and skills in `read`.
  Apply the [XQUIC C style](harness/development/coding.md#c-style) to C changes.
- Apply the [documentation rules](harness/development/coding.md#what-to-write) to docs and comments.
  For comment-only work, read the nearest contract from the path query, including when it appears under `references`.
- For reported protocol or behavior defects, use the [issue check](harness/skills/issue-check/SKILL.md) before implementing a fix or publishing a bug report.
- Follow [case ID allocation and reservation](harness/development/case-ids.md#client-to-server-case-id-namespace) before adding or changing endpoint IDs.
- Read the owning contract before changing module boundaries or wire behavior.
  Read the [architecture map](harness/spec/architecture.md) for boundary changes and the exact RFC or implemented draft section for wire changes.
- Add or update happy-path and abnormal-path unit tests for every production behavior change. For endpoint-visible behavior,
  apply the [coverage contract](harness/development/validation.md#required-coverage-contract) and record missing or unrun endpoint cases.
- Cite the exact RFC or draft section in a test or nearby implementation comment when it materially explains the protocol invariant.
- For code or test changes, check the path route's `update_when` and update affected contracts, routing, guidance, and validation in the same change.
  For a new module, register its contract and paths in routing.
- Before delivering code, test, or Harness changes, run the [incremental C and vendor check](harness/development/coding.md#static-check)
  and the [Harness static and regression checks](harness/development/validation.md#harness-checks).

## Done Evidence

Record acceptance results, validation commands and outcomes, and any coverage
or environment gaps in the [task evidence](harness/config/run-state.md#task-runs).
Before committing, follow the [commit format](harness/development/README.md#commit-messages).
For PRs, follow the [publication rules](harness/development/delivery.md#publication-workflow). Keep any required passing
[pre-review report](harness/development/delivery.md#aggregate-gate) uncommitted and tied to the exact published head.
