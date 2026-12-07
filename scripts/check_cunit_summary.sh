#!/usr/bin/env bash

set -eu

if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && "$2" != --focused ) ]]; then
    echo "Usage: bash scripts/check_cunit_summary.sh <log-file> [--focused]" >&2
    exit 2
fi

summary="$(awk '
    { sub(/^[0-9]+:[[:space:]]*/, "") }
    $1 == "tests" && NF == 6 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ \
        && $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && $6 ~ /^[0-9]+$/ {
        summary = ($2 + 0) " " ($3 + 0) " " ($4 + 0) " " ($5 + 0)
    }
    END { if (summary != "") print summary }
' "$1")"

if [[ -z "$summary" ]]; then
    echo "CUnit gate failed: test summary was not found" >&2
    exit 1
fi

read -r total ran passed failed <<< "$summary"
echo "CUnit summary: Total=${total} Ran=${ran} Passed=${passed} Failed=${failed}"

if (( failed != 0 )); then
    echo "CUnit gate failed: Failed=${failed}, expected 0" >&2
    exit 1
fi

if [[ "${2:-}" == --focused ]]; then
    echo "CUnit focused result: ${ran}/${total} CUnit tests selected, Failed=${failed}"
    exit 0
fi

if (( total == 0 )); then
    echo "CUnit gate failed: Total must be positive" >&2
    exit 1
fi
if (( ran != total )); then
    echo "CUnit gate failed: Ran=${ran} does not match Total=${total}" >&2
    exit 1
fi
if (( passed != total )); then
    echo "CUnit gate failed: Passed=${passed} does not match Total=${total}" >&2
    exit 1
fi

echo "CUnit result: ${ran}/${total} CUnit tests, Failed=${failed}"
