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

# TSA crash and restart at 10-node scale: clients go SECURE -> WARNING -> WAITING, then re-converge on the fresh csalt.
# Usage: tests/run_e2e_tsa_crash_10nodes.sh [--duration SECONDS] [--keep]

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${SPSEC_BUILD_DIR:-$REPO_ROOT/build}"
PARTICIPANT_BIN="$BUILD_DIR/spsec_participant"
KEYS_FILE="$SCRIPT_DIR/example_keys.txt"
DURATION=120
NODES=10
BASE_ID=110
KEEP=0

usage() {
  echo "Usage: $0 [--duration SECONDS] [--keep]" >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --duration) DURATION="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 1 ;;
  esac
done

if ! [[ "$DURATION" =~ ^[1-9][0-9]*$ ]] || (( DURATION < 30 )); then
  echo "--duration must be a positive integer ≥ 30" >&2
  exit 1
fi

RUNDIR="$(mktemp -d /tmp/spsec_tsa_crash.XXXXXX)"
TSA_PID=""
declare -A CLIENT_PIDS

log() { echo "[tsa-crash] $*"; }
fail() { echo "[tsa-crash] FAIL: $*" >&2; exit 1; }

cleanup() {
  local rc=$?
  if (( KEEP )); then
    log "leaving run dir and procs: $RUNDIR"
  else
    [[ -n "$TSA_PID" ]] && kill -9 "$TSA_PID" 2>/dev/null || true
    for pid in "${CLIENT_PIDS[@]}"; do
      kill -9 "$pid" 2>/dev/null || true
    done
    rm -rf "$RUNDIR"
  fi
  exit $rc
}
trap cleanup EXIT

if ! ip link show vcan0 &>/dev/null; then
  "$REPO_ROOT/setup_vcan.sh" || fail "vcan setup failed"
fi
[[ -x "$PARTICIPANT_BIN" ]] || fail "participant not built: $PARTICIPANT_BIN"

export SPSEC_STORAGE_PATH="$RUNDIR/storage"

log "Starting 10 participants (TSA @ $BASE_ID, clients $((BASE_ID+1))..$((BASE_ID+NODES-1)))"
TSA_LOG="$RUNDIR/tsa.log"
"$PARTICIPANT_BIN" -s vcan0 -i "vcan1" -p "$BASE_ID" -k "$KEYS_FILE" -t -l info \
  > "$TSA_LOG" 2>&1 &
TSA_PID=$!

for i in $(seq 1 $((NODES - 1))); do
  pid=$((BASE_ID + i))
  iface_in="vcan$((i + 1))"
  iface_out="vcan$((NODES + i + 1))"
  ip link add dev "$iface_in" type vcan 2>/dev/null || true
  ip link set up "$iface_in" 2>/dev/null || true
  "$PARTICIPANT_BIN" -s vcan0 -i "$iface_in" -p "$pid" -k "$KEYS_FILE" -l info \
    > "$RUNDIR/client_${pid}.log" 2>&1 &
  CLIENT_PIDS[$pid]=$!
done

# Wait for warmup so timesync propagates
log "Warmup: 5s"
sleep 5

# Phase 1: normal traffic for a portion of the duration
phase1=$(( DURATION / 3 ))
log "Phase 1: normal operation for ${phase1}s"
sleep "$phase1"

# Phase 2: SIGKILL the TSA
log "Phase 2: SIGKILL the TSA (PID $TSA_PID)"
# Remember how far each client log was at the kill, so that the checks below
# only look at transitions that happened afterwards.
declare -A LINES_AT_KILL LINES_AT_RESTART
for pid in "${!CLIENT_PIDS[@]}"; do
  LINES_AT_KILL[$pid]=$(wc -l < "$RUNDIR/client_${pid}.log")
done
kill -9 "$TSA_PID" 2>/dev/null || true
wait "$TSA_PID" 2>/dev/null || true
TSA_PID=""

phase2=$(( DURATION / 3 ))
log "Phase 2: observing WARNING -> WAITING transition for ${phase2}s"
sleep "$phase2"

# Phase 3: restart TSA with fresh csalt
log "Phase 3: restarting TSA with fresh csalt"
"$PARTICIPANT_BIN" -s vcan0 -i "vcan1" -p "$BASE_ID" -k "$KEYS_FILE" -t -l info \
  > "$RUNDIR/tsa_restart.log" 2>&1 &
TSA_PID=$!
for pid in "${!CLIENT_PIDS[@]}"; do
  LINES_AT_RESTART[$pid]=$(wc -l < "$RUNDIR/client_${pid}.log")
done

phase3=$(( DURATION - phase1 - phase2 ))
log "Phase 3: monitoring re-convergence for ${phase3}s"
sleep "$phase3"

# Inspect: after the kill every client must leave SECURE (Warning/Waiting),
# and after the TSA restart every client must return to SECURE.
ok=1
for pid in "${!CLIENT_PIDS[@]}"; do
  clog="$RUNDIR/client_${pid}.log"
  if ! kill -0 "${CLIENT_PIDS[$pid]}" 2>/dev/null; then
    fail "client $pid died during the run"
  fi
  left=$(tail -n +"$(( LINES_AT_KILL[$pid] + 1 ))" "$clog" \
    | grep -c "State transition: Secure -> \(Warning\|Waiting\)" || true)
  back=$(tail -n +"$(( LINES_AT_RESTART[$pid] + 1 ))" "$clog" \
    | grep -c "State transition: \(Waiting\|Warning\) -> Secure" || true)
  log "client $pid: left SECURE after kill=$left, back to SECURE after restart=$back"
  if (( left == 0 )); then
    log "FAIL: client $pid did not leave SECURE after the TSA was killed" >&2
    ok=0
  fi
  if (( back == 0 )); then
    log "FAIL: client $pid did not return to SECURE after the TSA restart" >&2
    ok=0
  fi
done

if ! kill -0 "$TSA_PID" 2>/dev/null; then
  log "FAIL: restarted TSA is not running" >&2
  ok=0
fi

if (( ok == 0 )); then
  fail "TSA crash/restart re-convergence not observed (logs: $RUNDIR, use --keep)"
fi

log "PASS: 10-node TSA crash + restart: all clients left and re-entered SECURE"
exit 0
