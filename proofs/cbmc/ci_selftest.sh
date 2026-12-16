#!/usr/bin/env bash
# Check how ci.sh judges each mark of proofs.list against each outcome of a
# proof, with a stub run.sh in place of CBMC: an "xfail" proof must be
# refuted by CBMC, and a build or tool error, or an unknown mark, must fail
# the job. Needs no CBMC.
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here/ci.sh" "$work/ci.sh"

# The stub plays the outcome that the harness name of the proof names.
cat > "$work/run.sh" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  verified)
    echo "$2 SUCCESSFUL"
    exit 0 ;;
  refuted)
    echo "$2 FAILED ** 1 of 9 failed (2 iterations)"
    echo "    [$2.assertion.1] line 1 assertion: FAILURE"
    exit 10 ;;
  build_error)
    echo "goto-cc failed for $1" >&2
    exit 2 ;;
  status_10_without_failure)
    exit 10 ;;
  killed)
    exit 137 ;;
esac
exit 99
EOF
chmod +x "$work/run.sh"

failures=0
# expect_ci <mark> <outcome> <ci.sh status> [line that the output must hold]
expect_ci()
{
  local mark=$1 outcome=$2 expected=$3 line=${4:-} out status
  printf '%s harness_x 8 %s\n' "$outcome" "$mark" > "$work/proofs.list"
  out=$(bash "$work/ci.sh" 2>&1)
  status=$?
  if [ "$status" -ne "$expected" ]; then
    echo "FAIL: mark '$mark', outcome $outcome: ci.sh exited $status, not $expected"
    printf '%s\n' "$out" | sed 's/^/    /'
    failures=$((failures + 1))
  elif [ -n "$line" ] && ! printf '%s\n' "$out" | grep -qF -- "$line"; then
    echo "FAIL: mark '$mark', outcome $outcome: no line '$line' in"
    printf '%s\n' "$out" | sed 's/^/    /'
    failures=$((failures + 1))
  fi
}

expect_ci pass verified 0
expect_ci pass refuted 1 "::error::refuted harness_x failed"
expect_ci pass build_error 1 "::error::build_error harness_x: build or tool error (status 2)"
expect_ci xfail refuted 0
expect_ci xfail verified 0 "::warning::verified harness_x now passes"
expect_ci xfail build_error 1 "::error::build_error harness_x: build or tool error (status 2)"
expect_ci xfail status_10_without_failure 1 "build or tool error (status 10)"
expect_ci xfail killed 1 "build or tool error (status 137)"
expect_ci xfial refuted 1 "::error::refuted harness_x: unknown mark 'xfial'"
expect_ci "" refuted 1 "unknown mark ''"

if [ "$failures" -ne 0 ]; then
  echo "ci_selftest=fail failures=$failures"
  exit 1
fi
echo "ci_selftest=pass"
