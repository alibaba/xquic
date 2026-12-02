# Validation

XQUIC validation is layered so local development can get fast feedback while
pull requests can provide broader evidence.

See the [development workflow](README.md) for requirement and branch gates
and the [delivery contract](delivery.md) for pull requests. Use the
[`xquic-build` skill](../skills/xquic-build/SKILL.md) for
build-only platform orientation and the
[`validate` skill](../skills/validate/SKILL.md) for test or validation gates.

## Entry Point

Use the repository-wide script from the repository root:

```bash
./scripts/validate.sh build
./scripts/validate.sh test
```

The commands are intentionally independent of issue and pull request numbers.
Build and unit-test validation default to `build/validation/`. The explicit
`full` level runs the full case suite. Use targeted selectors for focused
endpoint validation.

For feature-gated code, select the feature by manifest key:

```bash
./scripts/validate.sh build --feature <feature>
./scripts/validate.sh test --feature <feature>
```

The script reads feature flags and feature unit-test names from
`harness/routing.yml`. Validation enables WebTransport by default;
use `XQC_ENABLE_WEBTRANSPORT=OFF ./scripts/validate.sh test` for disabled
coverage, including in a reused build directory. `--feature webtransport`
explicitly enables it and adds focused feature checks. Other optional features
remain disabled unless selected. Endpoint groups use the retained CMake cache
to determine which capabilities can run.

## Required Coverage Contract

Every production behavior change must include tests tied to the changed path.
The required minimum is:

- one happy-path unit test;
- one abnormal, rejection, boundary, or error-branch unit test;
- endpoint-visible happy-path coverage; and
- endpoint-visible abnormal-path coverage.

When `scripts/case_test.sh` cases are added, the paired cases must use
distinct `case_print_result` names and exercise a real client-to-server path
using the existing `tests/` or `demo/` executables. Their assertions must prove
the expected endpoint-visible result. For an error path, prove the specific
rejection, connection error, close, or recovery behavior rather than accepting any
failure. Record missing or unrun client-to-server coverage as a gap.
Use targeted execution for applicable cases.

Documentation-only changes are exempt from runtime test creation and instead
use link, format, and command-syntax checks. Validation-tooling changes require
the closest deterministic self-checks. The pull request must state why paired
runtime coverage does not apply.

Reliable-reset ticket policy changes must exercise all four saved/current
capability combinations, PSK reuse after early-data rejection, and refreshed
tickets. TLS units also cover default and configured 48/80-byte keys and
legacy unbound contexts on both BoringSSL and BabaSSL. BabaSSL coverage also
rejects malformed ticket appdata and checks subsequent refreshed tickets.
Endpoint cases 909–912 verify
the [reset ticket contract](../spec/transport/reliable-stream-reset.md#0-rtt-session-tickets);
701/702 retain the existing non-reset parameter checks.

Harness-only changes must also run:

```bash
bash harness/scripts/xqc_harness_check.sh
```

See [case ID allocation](case-ids.md) when adding a client-to-server case.

## Levels

### Build

`./scripts/validate.sh build`

- configures a Debug build;
- uses BoringSSL by default;
- enables the core test and example targets;
- enables the congestion-control and QPACK compatibility symbols required by
  the existing test and example targets;
- disables optional MoQ support; and
- compiles the configured targets;
- builds BoringSSL from an already-present local source checkout when the
  default static libraries are missing; and
- prepares local runtime fixture files, including the test server certificate,
  without running tests.

This is the minimum check for documentation that changes build commands and
for implementation work that cannot yet run tests. It is not sufficient
pre-PR evidence for a production behavior change.

### Test

`./scripts/validate.sh test`

Runs the Build level and then the verbose CTest unit suite. The validator
extracts and records CUnit's `Total`, `Ran`, `Passed`, and `Failed` counts.
Resolve a failed build before continuing with tests.
With `XQC_TEST_NAME` unset, the complete-suite gate requires `Ran == Total`
and `Failed == 0`. A top-level `CTest 1/1` result alone does not satisfy this
gate.

With `--feature <feature>`, the script applies only that feature's manifest
flags, runs the complete unit suite, then reruns the feature unit tests listed
in the manifest so the log contains explicit feature evidence.

### Full

`XQC_BUILD_DIR=build ./scripts/validate.sh full`

Runs the Test level and the existing `scripts/case_test.sh` integration suite.
Use this explicit full-suite command when full case evidence is requested.
Use the targeted selectors for ordinary iteration and pre-PR checks.

Protocol-specific interoperability, sanitizers, coverage, alternate TLS
backends, optional modules, and platform matrices remain additional checks.
They should be selected by change risk or CI policy rather than hidden inside
an issue-specific build.

## Mandatory Local Pre-PR Gate

Before creating or moving a production code pull request to review:

1. Confirm the paired unit tests and paired client-to-server case tests exist.
   For new cases, confirm their distinct IDs are registered in the correct
   namespace, have never appeared in the current tree or Git history, and are
   not reserved by another open pull request.
2. Run the complete local unit suite with no focused-test selector:

   ```bash
   unset XQC_TEST_NAME
   ./scripts/validate.sh test
   ```

3. Confirm the emitted CUnit summary reports `Ran == Total` and `Failed == 0`.
   Record the real result as `<Ran>/<Total> CUnit tests`; do not use
   `CTest 1/1` as the unit-suite evidence or substitute a fixed example count.
4. Run targeted client-to-server commands only when the relevant blocks can be
   executed directly and recorded without the legacy full `case_test.sh` suite.
   Use `XQC_BUILD_DIR=build ./scripts/validate.sh full` only when explicitly
   requested or when the change owner accepts the full-suite cost.
5. Require all unit tests to pass before submitting the pull request. For
   endpoint-visible behavior, report targeted case results when available;
   otherwise report the case-test gap instead of claiming local regression is
   complete.
6. Repeat the [reservation scan](case-ids.md) for every new case ID before
   creating or updating the pull request.

Retain the detailed gate evidence locally: exact commands, CUnit counts, unit
and case names, case IDs and namespaces, results, and reservation snapshots.
The [delivery contract](delivery.md) owns the concise PR summary.

A focused unit test is iteration evidence only. A missing unit test, failed
test, or environment blocker does not satisfy the gate; keep the pull request
in draft until the accepted gate passes. Repeat the gate after every
subsequent code change so the recorded evidence matches the pull request's
current head.
After publishing, follow the [case ID registry](case-ids.md) if a collision
invalidates the gate.

## GitHub Actions evidence

The [Build workflow](../../.github/workflows/build.yml) runs Ubuntu
BoringSSL and BabaSSL jobs with CUnit and selected parallel endpoints.
The macOS job builds. QUIC and WebTransport interoperability have their own
[workflows](../../.github/workflows/).
The BoringSSL job runs the static harness check before dependency setup,
compilation, and product tests. Bind evidence to the exact workflow run,
attempt, job, and its actual checked-out SHA. A failure in the harness step
leaves subsequent product tests unrun in that job. Use the
[CI skill](../skills/gh-fix-ci/SKILL.md) for reproduction.

## Configuration

The default profile supports macOS and Linux with a prebuilt BoringSSL
checkout. Override paths without editing the script:

```bash
XQC_BUILD_DIR=build/debug \
XQC_SSL_PATH=/path/to/boringssl \
./scripts/validate.sh test
```

During test development, run one registered CUnit test by name:

```bash
XQC_TEST_NAME=xqc_test_h3_stream ./scripts/validate.sh test
```

A focused test is fast feedback, not a replacement for the complete local unit
gate.

Supported environment variables:

- `XQC_BUILD_DIR`: CMake build directory.
- `XQC_BUILD_TYPE`: CMake build type, default `Debug`.
- `XQC_BUILD_JOBS`: maximum parallel build jobs.
- `XQC_SSL_TYPE`: TLS backend name, default `boringssl`.
- `XQC_SSL_PATH`: TLS backend root.
- `XQC_SSL_INCLUDE`: explicit TLS include directory.
- `XQC_SSL_LIBS`: semicolon-separated TLS library paths.
- `XQC_BUILD_SSL`: TLS backend build mode, `auto`, `on`, or `off`.
- `XQC_PREPARE_RUNTIME_FILES`: whether to prepare local runtime fixture files,
  `on` or `off`.
- `XQC_TEST_NAME`: optional registered CUnit test name for focused feedback.
- `XQC_VALIDATION_ARTIFACT_DIR`: validation evidence directory.

Supported feature-profile options:

- `--feature <feature>`: enable only the feature flags listed for that
  manifest feature.
- `--list-features`: print available manifest feature keys.
- `--dry-run`: print the selected level, feature, feature CMake arguments,
  and feature unit tests without configuring or building.

The script does not install packages, clone dependencies, or modify external
services. Dependency provisioning remains an explicit environment setup step.

## Artifacts

Each invocation writes ignored artifacts below
`build/validation/artifacts/` by default. Explicit full case-suite runs may
write them below `build/artifacts/` when `XQC_BUILD_DIR=build` is selected.
For command history, hypotheses, and retained evidence, use the
[local state contract](../config/run-state.md).

- `environment.txt`: commit, branch, platform, compiler, CMake version, and
  selected profile;
- `<level>.log`: complete command output for the selected validation level,
  including the normalized CUnit summary and gate result.

Pull requests summarize the aggregate gate and case meanings without repeating
commands. Raw logs retain the detailed evidence for diagnosis and audit.

The current CMake configuration generates `include/xquic/xqc_configure.h` in
the source tree. The validation script preserves and restores its pre-build
contents so validation does not leave a source diff.

## Targeted Endpoint Case Discovery

Use the [endpoint runner guide](../../tests/case_test/README.md) for
selection, execution, case registration, and scheduler self-tests. Use a
named case with `--execution-plan` to verify exact selection. Use
`--execute` with the matching build to obtain passing or failing case evidence.
