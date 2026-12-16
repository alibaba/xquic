---
name: gh-fix-ci
description: Debug and fix failing GitHub PR checks for xquic. Use when a PR, branch, or commit has failed CI, GitHub Actions, build checks, test checks, or requested validation failures that should be diagnosed from logs before editing.
---

# GitHub Fix CI

## Workflow

1. Identify the failing check, run ID, attempt, job, and first failing
   command. Use the check link or GitHub tools. With `gh`, use
   `gh run view <run> --attempt <attempt> --job <job> --log`.
2. Record the actual checkout SHA from the job. PR head, event base, and
   tested merge SHA can differ. Choose a comparison SHA from the same
   workflow's last passing checkout, or use the verified event base.
3. Read the workflow at the tested SHA. The
   [GitHub validation stages](../../development/validation.md#github-actions-evidence)
   separate the harness gate, build, CUnit, endpoints, and reporting.
   Report a later stage as unrun when an earlier step stopped the job.
4. Reproduce the first failing step at both SHAs with matching runner OS,
   tools, and inputs. For the harness gate, match Ruby, Psych/libyaml,
   locale, and `RUBYOPT`. Restore the original event PR body through
   `XQC_PR_BODY_PATH` when used. For an encoding symptom, hold the inputs
   fixed and compare the original and UTF-8 locales.
5. Query `ruby harness/scripts/context.rb --task ci --path <path>` after
   locating the failure.
   For a fix, add the task and path context relevant to the change. Apply the
   [development gates](../../development/README.md) before editing source,
   tests, or tooling.
   Fix the proven cause, rerun the relevant step, and record commands,
   results, and unrun gates in the [task run](../../config/run-state.md).

## Guardrails

- Use the actual run logs to establish the failure.
- Do not paper over test failures by weakening assertions unless the expected behavior is proven wrong.
- Do not run destructive Git commands unless the user explicitly asks and local changes are preserved.
- Do not push fixes without showing the commit/push scope and receiving confirmation, unless the user already requested push in the same task.
