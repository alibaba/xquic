---
name: xquic-pr-pre-review
description: Decide whether a published draft XQUIC code PR is ready for review. Use when asked for final code review or to move a code PR out of draft.
---

# XQUIC PR Pre-Review

Review the published pull request's exact base-to-head diff. Require its
GitHub PR number and URL. Use the
[local review directory](../../config/run-state.md#pr-pre-review) for the
report and reusable review inputs. Verify the [contribution gates](../../development/delivery.md#contribution-gates)
before changing the PR's review state.

## Local Review Workspace
1. Use the uncommitted report in the linked review directory. Before
   rerunning a review, read the existing retrospective and local
   artifacts as hypotheses and reproduction inputs, then rewrite the current
   retrospective for the new head.
2. Keep reusable reviewer-created source, patches, scripts, and inputs with
   the report. Run them against the exact published PR head using the normal
   build and test-runtime directories. Keep the submitted diff intact.
3. Index every retained artifact in the retrospective with its relative path,
   purpose, reviewed head, exact reproduction command, and result. Mark stale
   artifacts explicitly; never treat a prior-head result as current evidence.

## Inputs and Gate
1. Fetch the pull request from GitHub. Record its number, URL, base commit,
   published head commit, changed files, draft state, and review time.
2. Use a clean checkout of the published head. Review the diff from its merge
   base with the recorded PR base (`git diff <base>...<head>`). Read the
   changed implementation, callers, tests, architecture map, and
   adjacent module documentation. Treat the PR and issue descriptions as
   context, not evidence.
3. For protocol behavior, retrieve the authoritative text from RFC Editor or
   the IETF Datatracker. Pin an Internet-Draft to the revision implemented by
   the repository. Record the document URL, exact section, normative keyword,
   and a source excerpt of no more than 25 words. Do not rely on a quotation
   copied into the PR or issue.
4. Use `pass`, `fail`, `inconclusive`, or `not-applicable` for each section.
   For `not-applicable`, give the concrete scope reason in that section's Conclusion.
5. Set `pre_review_result: true` only when `format_result` is `pass` and
   every numbered section is `pass` or justified `not-applicable`. Otherwise
   record `pre_review_result: false`.
6. Before moving the PR out of draft, fetch its current URL and SHAs again and
   run the [report check](check_report.rb) with those values. It checks the
   report identity, section statuses and recorded decisions. Rerun the review
   if either SHA changed. Inspect the cited evidence and each scope reason
   before accepting a passing report.

```bash check
ruby harness/skills/xquic-pr-pre-review/check_report.rb "$report" "$pr_url" "$base_sha" "$head_sha"
```

If the official specification, reviewed source, or current-head validation
evidence cannot be inspected, return `inconclusive`; never infer a pass.

## 1. RFC Conformance
- Derive the affected protocol mechanism from the code and wire behavior.
- Compare every changed state transition, limit, role restriction, error code,
  and peer-visible result with the authoritative section.
- Trace peer input from parsing through validation, state mutation, and error
  handling. Cite current file and line evidence.
- Check interactions with related RFC requirements and negotiated extensions,
  not only the paragraph cited by the PR.
- Check verified RFC errata or pinned-draft changes that alter the cited
  mechanism.
- Fail on a semantic deviation unless the RFC permits the implementation
  choice and the report explains that allowance.

## 2. Validation Coverage
- For product changes, collect exact-head results from [scripts/validate.sh](../../../scripts/validate.sh)
  using the [local pre-PR gate](../../development/validation.md#mandatory-local-pre-pr-gate).
  For other changes apply the [coverage contract](../../development/validation.md#required-coverage-contract).
  Compare assertions to changed behavior and verify selectors for added cases.
  Mark a verified coverage gap as `fail` and an unverified result as `inconclusive`.

### Format evidence

Run the [static checks](../../development/validation.md#static-checks) on the
clean reviewed head with the merge-base SHA. Apply the [branch and commit check](../../development/README.md#commit-messages)
with the published base, head and branch as part of the contribution gates.
Record the static command, exit status and log path in section 2. Use the
[C check coverage table](../../development/coding.md#static-check) to identify
the remaining manual checks. Account explicitly for **structure member alignment,
CUnit callback naming and signatures, and `if` layout**. For each, cite the
reviewed file and line with the finding, or give a diff-specific reason it does
not apply. When all three are outside scope, one reason covering them suffices.

Record `format_result: fail` for a verified violation, `inconclusive` for
missing, stale or uninspectable evidence, and `pass` only when the command
succeeded and every applicable manual check has evidence. Product test results
belong in the coverage evidence field.

## 3. Adversarial Bad Case
- Construct the smallest peer-controlled input or event sequence that could
  bypass the RFC guard. Consider boundary values, duplicate or reordered
  frames, wrong endpoint roles, invalid state transitions, truncated or
  non-canonical encodings, retransmission, 0-RTT, and callback reentrancy when
  relevant.
- Trace the bad case through the actual parser and state machine. Attempt an
  executable focused unit or client-to-server reproduction when the local
  environment permits it.
- Keep all abnormal-case code and supporting artifacts in the fixed local
  review directory; do not modify the submitted diff.
- Fail when the bad case bypasses the intended restriction or exposes an
  unhandled state. Return `inconclusive` when a material bad case cannot be
  executed or ruled out.

## 4. Performance and Compiler Optimization
- Identify whether the change is on a packet, frame, stream, request, timer, or
  connection hot path and estimate its invocation frequency.
- Compare the time complexity and critical-path work with viable alternatives.
  Check repeated scans, avoidable parsing, allocations, copies, branches,
  cache-unfriendly access, locking, and contention.
- Inspect whether types, aliasing, control flow, data layout, and function
  boundaries allow the configured compiler to inline, fold constants,
  eliminate dead work, and vectorize where useful.
- Read the actual release build flags before assuming an optimization is
  enabled.
- Use optimized-build assembly, compiler remarks, profiles, or benchmarks for
  material performance claims when practical. Do not call an implementation
  optimal without evidence.
- Fail on an avoidable asymptotic regression or a material hot-path slowdown
  without a correctness requirement or measured tradeoff.

## 5. Memory Safety and Footprint
- Build an ownership and lifetime map for every touched allocation, buffer,
  pointer, list node, callback context, and borrowed reference.
- Check success, error, timeout, close, retry, and reentrant callback paths for
  leaks, double frees, use-after-free, stale aliases, null dereferences,
  integer overflow, out-of-bounds access, and length/capacity mismatches.
- Quantify new long-lived bytes per connection, stream, request, and path.
  Project server cost at realistic concurrency and check for unbounded or
  peer-controlled retention.
- Use sanitizer, static-analysis, or focused stress evidence when the changed
  ownership or bounds cannot be proved by inspection.
- Prefer execution efficiency when memory footprint and speed conflict, but
  record the alternatives, concurrency cost, measured or reasoned speed
  benefit, and why the retained memory is bounded and acceptable.

## Report Format
Write exactly five numbered review sections after the metadata:
```markdown
---
reviewed_base: <commit>
reviewed_head: <commit>
review_target: <PR URL>
review_time_utc: <timestamp>
review_artifact_dir: <expanded absolute review directory>
review_artifacts: <relative paths and reviewed heads, or none>
format_result: <pass|fail|inconclusive>
pre_review_result: <true|false>
---

# XQUIC PR Pre-Review
## 1. RFC Conformance
Status: <pass|fail|inconclusive|not-applicable>
Sources: <official document, section, URL>
Evidence: <source/tests and short authoritative excerpt>
Findings: <blocking and non-blocking findings, or none>
Conclusion: <reasoned conclusion>
## 2. Validation Coverage
Status: <...>
Evidence: <positive/negative unit and end-to-end case IDs/results>
Format evidence: <command, exit status, log, manual findings with file:line or scope reasons>
Findings: <...>
Conclusion: <...>
## 3. Adversarial Bad Case
Status: <...>
Attempt: <constructed input or sequence and execution result>
Artifacts: <relative paths, reviewed heads, commands, and results, or none>
Findings: <...>
Conclusion: <...>
## 4. Performance and Compiler Optimization
Status: <...>
Evidence: <hot path, complexity, compiler and measurement evidence>
Findings: <...>
Conclusion: <...>
## 5. Memory Safety and Footprint
Status: <...>
Evidence: <ownership, bounds, per-scope footprint and concurrency estimate>
Tradeoff: <memory versus execution-efficiency decision>
Findings: <...>
Conclusion: <...>
```

For every blocking finding, cite the reviewed file and line, explain the
failure mode, and state the minimum condition for the gate to pass. Do not fix
the PR while performing pre-review unless the user separately requests it.
