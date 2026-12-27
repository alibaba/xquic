#!/bin/bash
# Check committed harness layout, routing, registrations, and log formats.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ruby "${ROOT_DIR}/harness/scripts/context_check.rb" "${ROOT_DIR}"
ruby "${ROOT_DIR}/harness/scripts/harness_manifest_check.rb" "${ROOT_DIR}"
ruby "${ROOT_DIR}/harness/scripts/check_log_format.rb" "${ROOT_DIR}"
echo "Harness check: PASS"
