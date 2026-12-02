# XQUIC Agent Guide

XQUIC implements QUIC, HTTP/3, WebTransport, and MoQ in C. Check the
requested base, branch, and Git status first. Preserve unrelated edits,
staged changes, and user files.

## Select context

1. Run `ruby harness/scripts/context.rb --list` to find the task trigger.
2. Run `ruby harness/scripts/context.rb --task <task> --path <path>`.
   Repeat either option for combined tasks or several known paths. For a
   symptom, start with the task and query again after locating files.
3. Read the returned `read` files. Choose from `references` based on the
   behavior at issue. Inspect source for unmatched paths.

Select `code` before implementing. Select `docs` for comment-only work,
`analysis` for behavior questions, `test` for validation, and `ci` for
GitHub check failures. Use `issue-check` for an alleged defect requiring
verification. Use `issue` for issue drafting or submission.

## Maintain and finish

- Select `harness` when changing routing, skills, or agent instructions.
  The [harness index](harness/README.md) explains their ownership.
- Select `long-task` for plans, evidence, or handoff that must survive a build
  cleanup or context change.
- Inspect callers, public contracts, and related tests before edits. Leave
  vendored files alone. Run the selected validation and report any gaps.
- Verify harness changes with `bash harness/scripts/xqc_harness_check.sh`.
  Select `git` for commit and publication rules, and the applicable PR task
  for a published change.
