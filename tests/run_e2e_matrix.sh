#!/usr/bin/env bash

#
# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.
#

# Matrix runner for run_e2e.sh over salt lengths, algorithms (AES-GCM, ASCON-128) and backends (wolfSSL, mbedTLS).
# Usage: tests/run_e2e_matrix.sh
set -uo pipefail

E2E_LINUX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$E2E_LINUX_DIR/participant_env.sh"

CASE_NAMES=()
CASE_RESULTS=()
OVERALL_RC=0

run_case() {
  local name="$1"; shift
  echo
  echo "===== [$name] ====="
  if "$E2E_LINUX_DIR/run_e2e.sh" "$@"; then
    CASE_NAMES+=("$name"); CASE_RESULTS+=("PASS")
  else
    CASE_NAMES+=("$name"); CASE_RESULTS+=("FAIL")
    OVERALL_RC=1
  fi
}

# --- ASCON-128 (works on the plain default build - the data-plane nonce
# length is derived per-algorithm at runtime, not a build option) -----------
SPSEC_BUILD_DIR="$REPO_ROOT/build" \
  run_case "ascon" \
  --participant-keys "$SCRIPT_DIR/example_keys.txt" --algo ascon

# --- participant crypto backend, AES-GCM ------------------------
SPSEC_BUILD_DIR="$REPO_ROOT/build" \
  run_case "backend: wolfssl(participant)" \
  --participant-keys "$SCRIPT_DIR/example_keys.txt"

SPSEC_BUILD_DIR="$REPO_ROOT/build_mbedtls" \
  run_case "backend: mbedtls(participant)" \
  --participant-keys "$SCRIPT_DIR/example_keys.txt"

echo
echo "===== run_e2e_matrix.sh summary ====="
for i in "${!CASE_NAMES[@]}"; do
  printf "%-55s %s\n" "${CASE_NAMES[$i]}" "${CASE_RESULTS[$i]}"
done
echo
if [[ $OVERALL_RC -eq 0 ]]; then
  echo "RESULT: ALL PASS"
else
  echo "RESULT: SOME FAILED"
fi
exit $OVERALL_RC
