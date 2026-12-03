---
name: validate
description: Apply the XQUIC validation gate. Use when choosing or running verification for XQUIC changes, collecting regression evidence, or verifying the local gate for a code pull request.
---

# XQUIC Validate

1. Identify the changed behavior and evidence needed. Apply the
   [coverage rules](../../development/validation.md#required-coverage-contract)
   to classify production, documentation-only, and validation-tooling work.
2. Select the matching [validation level](../../development/validation.md#levels).
   For feature-gated paths, use the registered profile. During iteration use
   a focused CUnit test or a targeted endpoint selector when it provides the
   relevant evidence.
3. For a production code PR, apply the
   [local pre-PR gate](../../development/validation.md#mandatory-local-pre-pr-gate)
   to the current head. Confirm generated files such as
   `include/xquic/xqc_configure.h` are absent from the source diff.
4. Report changed scope and observed results, including unrun checks and
   blockers. Keep exact commands and raw outputs with validation evidence.
   When preparing the PR body, select `pr`. For a final code review, pass the
   results to `pr-review`.

Keep production code unchanged when asked only to validate. If compilation is
blocked by environment setup, select `build` for diagnosis. Report missing tools
or dependencies. Package installs, dependency clones, and external service
changes require separate authorization.
