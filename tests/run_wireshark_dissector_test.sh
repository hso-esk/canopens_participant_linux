#!/usr/bin/env bash

# /*
#  * Copyright (c) 2026
#  *
#  * Hochschule Offenburg, University of Applied Sciences
#  * Institute for reliable Embedded Systems
#  * and Communications Electronic (ivESK)
#  *
#  * This file is licensed as described in the "LICENSE" file
#  * included within the root folder of this work.
#  */

# Wireshark dissector test (ctest: wireshark_dissector) running tests/wireshark/spsec_dissector_test.py; needs tshark,
# no CAN interface. Usage: tests/run_wireshark_dissector_test.sh [--keep]

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DISSECTOR="${SPSEC_DISSECTOR:-$REPO_ROOT/wireshark/spsec.lua}"
ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) ARGS+=(--keep); shift ;;
    -h|--help) echo "Usage: $0 [--keep]"; exit 0 ;;
    *) echo "Usage: $0 [--keep]" >&2; exit 1 ;;
  esac
done

if ! command -v tshark >/dev/null 2>&1; then
  echo "ERROR: tshark not installed (sudo apt-get install tshark)" >&2
  exit 1
fi
if [[ ! -f "$DISSECTOR" ]]; then
  echo "ERROR: dissector not found: $DISSECTOR" >&2
  exit 1
fi

exec python3 "$SCRIPT_DIR/wireshark/spsec_dissector_test.py" --dissector "$DISSECTOR" "${ARGS[@]}"
