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

# Power-cut simulation: kill a participant mid key write; nvol_storage atomic rename must prevent corruption.
# Usage: tests/run_e2e_power_cut.sh [--iterations N] [--keep]

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${SPSEC_BUILD_DIR:-$REPO_ROOT/build}"
PARTICIPANT_BIN="$BUILD_DIR/spsec_participant"
KEYS_FILE="$SCRIPT_DIR/example_keys.txt"
ITERATIONS=20
KEEP=0

usage() {
  echo "Usage: $0 [--iterations N] [--keep]" >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iterations) ITERATIONS="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 1 ;;
  esac
done

RUNDIR="$(mktemp -d /tmp/spsec_powercut.XXXXXX)"
STORAGE_DIR="$RUNDIR/storage"
OVERALL_RC=0

log() { echo "[powercut] $*"; }
fail() { echo "[powercut] FAIL: $*" >&2; OVERALL_RC=1; }

cleanup() {
  local rc=$?
  if (( KEEP )); then
    log "leaving run dir: $RUNDIR"
  else
    [[ $OVERALL_RC -eq 0 ]] && rm -rf "$RUNDIR"
  fi
  exit $rc
}
trap cleanup EXIT

if ! ip link show vcan0 &>/dev/null; then
  "$REPO_ROOT/setup_vcan.sh" || fail "vcan setup failed"
fi
[[ -x "$PARTICIPANT_BIN" ]] || fail "participant not built: $PARTICIPANT_BIN"

mkdir -p "$STORAGE_DIR"

export SPSEC_STORAGE_PATH="$STORAGE_DIR"

# Reference run: record the size of every key file after the startup writes. Atomic temp-file + rename means any file
# present after a kill has its full size; contents are encrypted, so the restart log check covers unreadable files.
REF_STORAGE="$RUNDIR/ref_storage"
mkdir -p "$REF_STORAGE"
SPSEC_STORAGE_PATH="$REF_STORAGE" "$PARTICIPANT_BIN" -s vcan0 -i vcan1 -p 120 \
  -k "$KEYS_FILE" -l info > "$RUNDIR/ref.log" 2>&1 &
REF_PID=$!
sleep 1.0
kill -9 "$REF_PID" 2>/dev/null || true
wait "$REF_PID" 2>/dev/null || true
REF_SUMS="$RUNDIR/ref.sums"
(cd "$REF_STORAGE" && find . -path '*/keys/*' -type f ! -name '*.tmp' -print0 \
  | sort -z | xargs -0 stat -c '%s %n') > "$REF_SUMS" 2>/dev/null
if [[ ! -s "$REF_SUMS" ]]; then
  fail "reference run stored no key files; cannot check for corruption"
  cat "$RUNDIR/ref.log"
  exit 1
fi

# Every key file present in $1 must have the reference size.
check_keys_intact() {
  local dir="$1" what="$2" f sum ref
  while IFS= read -r f; do
    sum=$(stat -c '%s' "$dir/$f")
    ref=$(awk -v p="$f" '$2 == p { print $1 }' "$REF_SUMS")
    if [[ -z "$ref" ]]; then
      fail "$what: unexpected key file $f"
    elif [[ "$sum" != "$ref" ]]; then
      fail "$what: key file $f is truncated or corrupt (size differs from reference)"
    fi
  done < <(cd "$dir" && find . -path '*/keys/*' -type f ! -name '*.tmp' | sort)
}

for iter in $(seq 1 "$ITERATIONS"); do
  log "Iteration $iter/$ITERATIONS"

  # Launch participant
  "$PARTICIPANT_BIN" -s vcan0 -i vcan1 -p 120 -k "$KEYS_FILE" -l info \
    > "$RUNDIR/run_${iter}.log" 2>&1 &
  PID=$!

  # Key writes happen in the first milliseconds; kill after a varying 0..19 ms delay
  # so iterations hit different points of the write sequence.
  sleep "0.0$(printf '%02d' $((RANDOM % 20)))"

  # SIGKILL it mid-startup, simulating a power cut
  kill -9 "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true

  # Check for orphan .tmp files
  tmp_files=$(find "$STORAGE_DIR" -name "*.tmp" 2>/dev/null | wc -l)
  bin_files=$(find "$STORAGE_DIR" -name "*.bin" 2>/dev/null | wc -l)
  log "  After kill: $tmp_files .tmp files, $bin_files .bin files"
  check_keys_intact "$STORAGE_DIR" "after kill (iter $iter)"

  # Restart and verify it boots
  "$PARTICIPANT_BIN" -s vcan0 -i vcan1 -p 120 -k "$KEYS_FILE" -l info \
    > "$RUNDIR/restart_${iter}.log" 2>&1 &
  PID2=$!
  sleep 1.0
  if ! kill -0 "$PID2" 2>/dev/null; then
    fail "participant failed to restart after power cut (iter $iter)"
    cat "$RUNDIR/restart_${iter}.log"
    continue
  fi
  kill -9 "$PID2" 2>/dev/null || true
  wait "$PID2" 2>/dev/null || true

  # The restart must have loaded/re-written its storage cleanly.
  if ! grep -q "Participant initialized successfully" "$RUNDIR/restart_${iter}.log"; then
    fail "restart did not finish initialisation (iter $iter)"
    tail -n 20 "$RUNDIR/restart_${iter}.log"
  fi
  if grep -q " - ERROR - " "$RUNDIR/restart_${iter}.log"; then
    fail "restart logged errors after power cut (iter $iter)"
    grep " - ERROR - " "$RUNDIR/restart_${iter}.log" | head -n 5
  fi
  if [[ -n "$(find "$STORAGE_DIR" -name '*.tmp' 2>/dev/null)" ]]; then
    fail "stale .tmp files remain after a completed restart (iter $iter)"
  fi
  check_keys_intact "$STORAGE_DIR" "after restart (iter $iter)"
  # Every reference key file must exist again after a clean restart.
  if (( $(find "$STORAGE_DIR" -path '*/keys/*' -type f ! -name '*.tmp' | wc -l) != $(wc -l < "$REF_SUMS") )); then
    fail "restart did not restore all key files (iter $iter)"
  fi

  # Clean .tmp between iterations to verify restart always works
  find "$STORAGE_DIR" -name "*.tmp" -delete 2>/dev/null || true
done

if (( OVERALL_RC == 0 )); then
  log "PASS: $ITERATIONS power-cut iterations completed without corruption"
fi
exit $OVERALL_RC
