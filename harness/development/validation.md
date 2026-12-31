# Validation

XQUIC validation is layered so local development can get fast feedback while
pull requests can provide broader evidence.

## Entry Point

Use the repository-wide script from the repository root:

```bash check
./scripts/validate.sh build
./scripts/validate.sh test
```

Keep build and validation directories, commands, targets, options, and CI jobs
independent of individual bugs, issues, and pull requests. Use feature profiles
and registered tests to select coverage.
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

For Reliable Reset TLS ticket policy changes, apply the
[ticket validation contract](../spec/transport/reliable-stream-reset.md#validation-contract).

## Static checks

Select `--task validate` for the static command. Set `base_sha` to the recorded
comparison commit (the merge base for a PR). From the repository root run:

```bash check
bash scripts/validate.sh static "$base_sha"
```

This runs the Harness layout, link, routing and registration checks, then the
[incremental C and vendor check](coding.md#static-check). The first failing
check exits nonzero. Run product and regression tests separately with `--task test`.

## Harness Checks

Run the [static checks](#static-checks) first, then the following commands
to cover the default locale and C/US-ASCII before delivering code, test, or Harness changes.
Use the [formatter configured for the C style check](coding.md#static-check).

```bash check
ruby tests/harness/harness_test.rb
LC_ALL=C LANG=C RUBYOPT=-EUS-ASCII bash harness/scripts/xqc_harness_check.sh
LC_ALL=C LANG=C RUBYOPT=-EUS-ASCII ruby tests/harness/harness_test.rb
```

The static gate checks links and Markdown anchors in the Harness and API guide,
contract paths cited by public headers, Bash examples marked
`bash check`, skill metadata, paths, CMake and CUnit registrations, and endpoint
case ownership in discovery mode. The regression suite exercises the real
formatter as well as routing and encoding fixtures.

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

Runs the Build level and then the verbose CTest unit suite. The shared
[CUnit gate](../../scripts/check_cunit_summary.sh) records `Total`, `Ran`,
`Passed`, and `Failed`. With `XQC_TEST_NAME` unset, it requires a nonempty suite
with `Ran == Passed == Total` and `Failed == 0`.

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

### Performance

`bash scripts/perf_bench.sh <build-dir>`

Runs each scenario of `tests/bench/baseline.txt` through `xqc_bench`
(`tests/bench/xqc_bench.c`), a client and a server in one process on a
simulated link with a virtual clock, under valgrind's cachegrind, and compares
the instructions executed in `src/`
and `include/` with the recorded counts. The counts repeat, to a few
instructions, for a given compiler and flags; the baseline holds those of the
Performance workflow, a `Release` build with the GCC of its Ubuntu 24.04
runner. A change that moves a count by more than the tolerance (1% by default)
records the new counts with `--update` from such a build in the same pull
request.

### Fuzzing

`tests/fuzz/` holds libFuzzer targets for the packet, frame, transport
parameter, token, QPACK, HTTP/3, WebTransport and MoQ parsers, and one that
connects a client and a server engine in memory. They build only with clang
and `-DXQC_ENABLE_FUZZ=ON`, which leaves every other build unchanged; the
[fuzzing README](../../tests/fuzz/README.md) lists the targets and the build
and run commands. The Fuzz workflow runs each target for a minute from its
seed corpus in `tests/fuzz/corpus/`:

```bash
scripts/fuzz_smoke.sh <build-dir> 60
```

Fuzzing is an additional check: a defect that it finds is fixed with paired
unit tests like any other, and its input may join the target's seed corpus.

## Mandatory Local Pre-PR Gate

Before creating or moving a production code pull request to review:

1. Confirm the [required coverage](#required-coverage-contract). When
   adding or changing a case ID, apply the
   [case ID rules](case-ids.md#client-to-server-case-id-namespace).
2. Run the complete local unit suite with no focused-test selector:

   ```bash check
   unset XQC_TEST_NAME
   ./scripts/validate.sh test
   ```

3. Record the shared gate's actual `<Ran>/<Total> CUnit tests` result in the
   validation evidence.
4. Run targeted client-to-server commands only when the relevant blocks can be
   executed directly and recorded without the legacy full `case_test.sh` suite.
   Use `XQC_BUILD_DIR=build ./scripts/validate.sh full` only when explicitly
   requested or when the change owner accepts the full-suite cost.
5. Require all unit tests to pass before submitting the pull request. For
   endpoint-visible behavior, report targeted case results when available;
   otherwise report the case-test gap instead of claiming local regression is
   complete.

Retain exact commands, paired unit and endpoint case names, case IDs and
namespaces, endpoint results or gaps, CUnit counts, and reservation snapshots
with the [local evidence](../config/run-state.md#task-runs).

A focused unit test supplies iteration evidence only. Missing or failed required
tests and environment blockers leave this gate unmet. Repeat it after each code change.
Supply its results to the [final code review](../skills/xquic-pr-pre-review/SKILL.md)
before moving the PR out of draft.

## GitHub Actions evidence

The [Build workflow](../../.github/workflows/build.yml) runs Ubuntu
BoringSSL and BabaSSL jobs with CUnit and selected parallel endpoints.
Both jobs use the shared CUnit count gate.
The Android job builds the shared library for arm64 with the runner's NDK
and links a client to it.
The macOS job builds. QUIC and WebTransport interoperability have their own
[workflows](../../.github/workflows/).
The BoringSSL job runs the static harness check before dependency setup,
compilation, and product tests. After setup it runs the Harness regression
suite in both locales. On pull requests it runs the
[C style check](coding.md#static-check) against the first parent of the
checked-out merge commit. Bind evidence to the exact workflow run,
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

For delivery, apply the [complete local unit gate](#mandatory-local-pre-pr-gate).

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
When asked only to validate, preserve product code, verify generated files
were restored, and record blockers. Select `build` for environment diagnosis
and obtain authorization before provisioning missing dependencies or services.

## Artifacts

Build and product test runs write ignored artifacts below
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
