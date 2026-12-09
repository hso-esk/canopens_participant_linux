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

# Test of tests/send_message.py on vcan0..vcan4 (SM_SECURE_IF, SM_A_IF, SM_B_IF, SM_SYNC_IF, SM_FREE_IF), incl. --setup.
# Usage: tests/run_e2e_send_message.sh [--keep] [--log-level LEVEL] [--no-probe] [--no-setup-test]
set -uo pipefail

E2E_LINUX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$E2E_LINUX_DIR/participant_env.sh"
BUILD_DIR="${SPSEC_BUILD_DIR:-$REPO_ROOT/build}"
PARTICIPANT_BIN="$BUILD_DIR/spsec_participant"
CONFIGURATOR_CLI="$CONFIGURATOR_DIR/spsec_cli.py"
KEYS_FILE="$SCRIPT_DIR/example_keys.txt"
SM="$SCRIPT_DIR/send_message.py"

SEC="${SM_SECURE_IF:-vcan0}"
AIF="${SM_A_IF:-vcan1}"
BIF="${SM_B_IF:-vcan2}"
SYNCIF="${SM_SYNC_IF:-vcan3}"
FREEIF="${SM_FREE_IF:-vcan4}"     # only listened on, for the "nothing arrives" case

KEEP=0
LOG_LEVEL="info"
DO_PROBE=1
DO_SETUP=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP=1; shift ;;
    --log-level) LOG_LEVEL="$2"; shift 2 ;;
    --no-probe) DO_PROBE=0; shift ;;
    --no-setup-test) DO_SETUP=0; shift ;;
    -h|--help)
      echo "Usage: $0 [--keep] [--log-level LEVEL] [--no-probe] [--no-setup-test]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

RUNDIR="$(mktemp -d /tmp/spsec_sendmsg.XXXXXX)"
declare -A PIDS
CHECK_NAMES=()
CHECK_RESULTS=()
OVERALL_RC=0

log()  { echo "[send_message_test] $*"; }
fail() { echo "[send_message_test] FAIL: $*" >&2; OVERALL_RC=1; }
add_check() {
  CHECK_NAMES+=("$1")
  CHECK_RESULTS+=("$2")
  [[ "$2" == "FAIL" ]] && OVERALL_RC=1
  return 0
}
# check NAME COMMAND...: PASS when the command succeeds
check() {
  local name="$1"; shift
  if "$@"; then add_check "$name" PASS; else add_check "$name" FAIL; fi
}

# The participants of this binary, by /proc/PID/exe (see run_e2e.sh): "pid cmdline" lines.
participants_running() {
  local target p exe
  target="$(readlink -f "$PARTICIPANT_BIN" 2>/dev/null)" || return 0
  [ -n "$target" ] || return 0
  for p in /proc/[0-9]*; do
    exe="$(readlink "$p/exe" 2>/dev/null)"
    exe="${exe% (deleted)}"
    if [ "$exe" = "$target" ]; then
      echo "${p#/proc/} $(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)"
    fi
  done
}
kill_participants() {
  local pid
  for pid in $(participants_running | cut -d' ' -f1); do kill "$pid" 2>/dev/null; done
  for _ in {1..30}; do [ -z "$(participants_running)" ] && return 0; sleep 0.1; done
  for pid in $(participants_running | cut -d' ' -f1); do kill -9 "$pid" 2>/dev/null; done
}

cleanup() {
  local rc=$?
  if [[ $KEEP -eq 1 ]]; then
    log "leaving processes running ($RUNDIR); stop them with: pkill -f $PARTICIPANT_BIN"
  else
    kill_participants
    jobs -p | xargs -r kill 2>/dev/null
    [[ $OVERALL_RC -eq 0 && $rc -eq 0 ]] && rm -rf "$RUNDIR"
  fi
  exit "$rc"
}
trap cleanup EXIT

wait_for_log() {
  local logfile="$1" pattern="$2" timeout="$3" waited=0
  while (( waited < timeout * 10 )); do
    grep -q "$pattern" "$logfile" 2>/dev/null && return 0
    sleep 0.1
    waited=$((waited + 1))
  done
  return 1
}

# --- 0. Preconditions ---------------------------------------------------------
for ifn in "$SEC" "$AIF" "$BIF" "$SYNCIF" "$FREEIF"; do
  if ! ip link show "$ifn" &>/dev/null; then
    echo "[send_message_test] interface $ifn is missing: sudo $REPO_ROOT/setup_vcan.sh" >&2
    exit 1
  fi
done
if [[ ! -x "$PARTICIPANT_BIN" ]]; then
  echo "[send_message_test] $PARTICIPANT_BIN not found. Build it first (build_linux/ or set SPSEC_BUILD_DIR)." >&2
  exit 1
fi
newest_src="$(find "$REPO_ROOT/src" "$REPO_ROOT/common" "$REPO_ROOT/platform" "$REPO_ROOT/spsec_can_protocol" "$REPO_ROOT/spsec_participant" -name '*.c' -newer "$PARTICIPANT_BIN" 2>/dev/null | head -1)"
if [[ -n "$newest_src" ]]; then
  echo "[send_message_test] $PARTICIPANT_BIN is older than $newest_src. Rebuild before running." >&2
  exit 1
fi
if [[ ! -f "$CONFIGURATOR_CLI" ]]; then
  echo "[send_message_test] $CONFIGURATOR_CLI not found: git submodule update --init canopens_configurator_python, or set SPSEC_CONFIGURATOR_SRC" >&2
  exit 1
fi
if ! python3 -c "import can, Crypto" 2>/dev/null; then
  echo "[send_message_test] Python configurator dependencies missing. Run:" >&2
  echo "  pip install -r $CONFIGURATOR_DIR/requirements.txt" >&2
  exit 1
fi
# Any participant that uses one of the interfaces (this binary or another one): do not run.
busy="$(ps -eo pid,args | grep '[s]psec_participant' | grep -E -- "-(s|i) ?($SEC|$AIF|$BIF|$SYNCIF)( |$)|--(secure|insecure)-if[= ]($SEC|$AIF|$BIF|$SYNCIF)( |$)" || true)"
if [[ -n "$busy" ]]; then
  echo "[send_message_test] a spsec_participant already uses $SEC/$AIF/$BIF/$SYNCIF (another E2E running?):" >&2
  echo "$busy" >&2
  exit 1
fi
export SPSEC_BUILD_DIR="$BUILD_DIR"
export SPSEC_STORAGE_PATH="$RUNDIR/data"

# send_message.py wrapper: run_sm NAME ARGS...  ->  $RUNDIR/NAME.out, status in SM_RC
run_sm() {
  local name="$1"; shift
  python3 "$SM" "$@" > "$RUNDIR/$name.out" 2>&1
  SM_RC=$?
}
out_has() { grep -q -- "$2" "$RUNDIR/$1.out"; }

# --- 1. Negative cases that need no participants -----------------------------------
log "negative: no participants"
run_sm neg_none --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x123 --data DEADBEEF --listen 1
check "no participants: exit status 2" test "$SM_RC" -eq 2
check "no participants: message names the start lines and the configurator" \
  bash -c "grep -q 'NOT set up' '$RUNDIR/neg_none.out' && grep -q -- '-t -s $SEC' '$RUNDIR/neg_none.out' && grep -q 'spsec_cli.py -i $SEC -p 120' '$RUNDIR/neg_none.out'"

log "negative: payload too long, bad identifiers, nothing to send, missing interface"
run_sm neg_long --insecure-if "$AIF" --id 0x123 --data "$(python3 -c "print('ab'*49)")"
check "payload of 49 bytes: exit status 1 and the 48 byte limit named" bash -c "test $SM_RC -eq 1 && grep -q '48 bytes' '$RUNDIR/neg_long.out'"
run_sm neg_long_text --insecure-if "$AIF" --text "$(python3 -c "print('x'*49)")"
check "text of 49 bytes: exit status 1" test "$SM_RC" -eq 1
run_sm neg_id --insecure-if "$AIF" --id 0x800 --data 01
check "identifier above 0x7FF without --extended: exit status 1" test "$SM_RC" -eq 1
run_sm neg_id_ctl --insecure-if "$AIF" --extended --id 0x1E000001 --data 01
check "control plane identifier: exit status 1" test "$SM_RC" -eq 1
run_sm neg_nothing --insecure-if "$AIF"
check "nothing to send: exit status 1" test "$SM_RC" -eq 1
run_sm neg_iface --insecure-if vcan99 --secure-if "$SEC" --id 0x123 --data 01
check "interface missing: exit status 2 and setup_vcan.sh named" bash -c "test $SM_RC -eq 2 && grep -q 'vcan99 does not exist' '$RUNDIR/neg_iface.out' && grep -q setup_vcan.sh '$RUNDIR/neg_iface.out'"

# --- 2. Participants, not provisioned -------------------------------------------------
log "starting participants (RUNDIR=$RUNDIR)"
"$PARTICIPANT_BIN" -t -s "$SEC" -i "$SYNCIF" -p 120 -l "$LOG_LEVEL" > "$RUNDIR/p120.log" 2>&1 &
PIDS[120]=$!
"$PARTICIPANT_BIN" -s "$SEC" -i "$AIF" -p 121 -l "$LOG_LEVEL" > "$RUNDIR/p121.log" 2>&1 &
PIDS[121]=$!
"$PARTICIPANT_BIN" -s "$SEC" -i "$BIF" -p 122 -l "$LOG_LEVEL" > "$RUNDIR/p122.log" 2>&1 &
PIDS[122]=$!
for pid in 120 121 122; do
  wait_for_log "$RUNDIR/p$pid.log" "Starting main loop" 10 || fail "participant $pid did not report 'Starting main loop' within 10s"
done

log "negative: participants run but are not provisioned"
run_sm neg_unprov --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x123 --data DEADBEEF --listen 1
check "not provisioned: exit status 2" test "$SM_RC" -eq 2
check "not provisioned: says not Secure and names the configurator command" \
  bash -c "grep -q 'not Secure' '$RUNDIR/neg_unprov.out' && grep -q 'spsec_cli.py -i $SEC -p 121' '$RUNDIR/neg_unprov.out'"
check "not provisioned: the script provisioned nothing (no participant is Secure)" \
  bash -c "! grep -q 'set SECURE state' '$RUNDIR/p121.log' '$RUNDIR/p122.log'"

# --- 3. Provisioning: the test's own setup -----------------------------------------------
CONFIGURATOR_OK=1
for pid in 120 121 122; do
  log "provisioning participant $pid (configurator)"
  if ! python3 "$CONFIGURATOR_CLI" -i "$SEC" -p "$pid" -k "$KEYS_FILE" > "$RUNDIR/cfg$pid.log" 2>&1; then
    fail "configurator run for pid $pid exited non-zero (see $RUNDIR/cfg$pid.log)"
    CONFIGURATOR_OK=0
  fi
done
add_check "configurator provisioning (test setup)" "$([[ $CONFIGURATOR_OK -eq 1 ]] && echo PASS || echo FAIL)"
for pid in 121 122; do
  wait_for_log "$RUNDIR/p$pid.log" "set SECURE state" 20 || true
done

# --- 4. Messages A -> B -------------------------------------------------------------------
log "A -> B: 5 frames, with the secure bus"
run_sm ab --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x123 --data DEADBEEF --count 5 --rate 20 \
  --listen 3 --show-wire --out "$RUNDIR/ab.txt"
check "A->B: exit status 0" test "$SM_RC" -eq 0
check "A->B: 5 frames arrived with id 0x123 and the sent data" \
  bash -c "test \"\$(grep -c '^123 deadbeef ' '$RUNDIR/ab.txt')\" -eq 5"
check "A->B: latency printed" out_has ab "latency="
check "A->B: the secure bus shows ciphertext, not the plaintext (5 frames)" \
  bash -c "test \$(grep -c 'ciphertext differs from the plaintext DEADBEEF' '$RUNDIR/ab.out') -eq 5 && ! grep -q 'PLAINTEXT VISIBLE' '$RUNDIR/ab.out'"
check "A->B: the 5 ciphertexts are all different" \
  bash -c "test \$(grep -o 'ciphertext=[0-9A-F]*' '$RUNDIR/ab.out' | sort -u | wc -l) -eq 5"

log "A -> B: text, 48 byte payload, empty payload, highest 11-bit id, 29-bit id"
run_sm text --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x181 --text "hello SPsec" --listen 3 --out "$RUNDIR/text.txt"
HELLO_HEX="$(python3 -c "print(b'hello SPsec'.hex())")"
check "text payload arrives (hello SPsec)" \
  bash -c "test $SM_RC -eq 0 && test \"\$(cut -d' ' -f1,2 '$RUNDIR/text.txt')\" = '181 $HELLO_HEX'"
MAX48="$(python3 -c "print(bytes(range(48)).hex())")"
run_sm max48 --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x7FF --data "$MAX48" --listen 3 --out "$RUNDIR/max48.txt"
check "48 byte payload with id 0x7FF arrives" \
  bash -c "test $SM_RC -eq 0 && test \"\$(cut -d' ' -f1,2 '$RUNDIR/max48.txt')\" = '7ff $MAX48'"
run_sm empty --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x055 --data "" --listen 3 --out "$RUNDIR/empty.txt"
check "empty payload arrives" bash -c "test $SM_RC -eq 0 && test \"\$(cut -d' ' -f1 '$RUNDIR/empty.txt')\" = '55'"
run_sm ext --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --extended --id 0x1234567 --data 0102030405 --listen 3 --out "$RUNDIR/ext.txt"
check "29-bit id 0x1234567 arrives" bash -c "test $SM_RC -eq 0 && test \"\$(cut -d' ' -f1,2 '$RUNDIR/ext.txt')\" = '1234567 0102030405'"

log "B -> A (the other direction), burst without rate limit"
run_sm ba --insecure-if "$BIF" --secure-if "$SEC" --listen-if "$AIF" --id 0x2A0 --data CAFE --count 20 --rate 0 --listen 3 --out "$RUNDIR/ba.txt"
check "B->A: 20 frames arrived" bash -c "test $SM_RC -eq 0 && test \"\$(grep -c '^2a0 cafe ' '$RUNDIR/ba.txt')\" -eq 20"

log "listen interface that nobody outputs on (--no-preflight, $FREEIF): the exit status says nothing arrived (3)"
run_sm lost --no-preflight --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$FREEIF" --id 0x123 --data 01 --listen 1
check "frames that do not arrive: exit status 3" bash -c "test $SM_RC -eq 3 && grep -q 'did NOT arrive' '$RUNDIR/lost.out'"

# --- 5. Echo mode and interactive mode ----------------------------------------------------------
log "echo on the peer, round trip A -> B -> echo -> B -> A"
python3 "$SM" --echo --secure-if "$SEC" --listen-if "$BIF" --listen 8 > "$RUNDIR/echo.out" 2>&1 &
ECHO_PID=$!
sleep 1.5
run_sm rt --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$AIF" --id 0x2A5 --data 0102030405 --count 3 --listen 3 --out "$RUNDIR/rt.txt"
wait "$ECHO_PID" 2>/dev/null
check "echo: 3 frames came back to A's insecure side" bash -c "test $SM_RC -eq 0 && test \"\$(grep -c '^2a5 0102030405 ' '$RUNDIR/rt.txt')\" -eq 3"
check "echo: the peer printed 3 echoes" bash -c "test \"\$(grep -c '\] echo id=0x2A5' '$RUNDIR/echo.out')\" -eq 3"

log "interactive"
printf '0x100 AABB\n0x101 text:hi\nCC\nquit\n' | python3 "$SM" --interactive --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --listen 3 --out "$RUNDIR/inter.txt" > "$RUNDIR/inter.out" 2>&1
INTER_RC=$?
check "interactive: 3 lines sent and arrived (ids 0x100, 0x101, 0x101 with the last id repeated)" \
  bash -c "test $INTER_RC -eq 0 && test \"\$(cut -d' ' -f1,2 '$RUNDIR/inter.txt' | tr '\n' ',')\" = '100 aabb,101 6869,101 cc,'"

# --- 6. Probe (opt-in, reads D0h through the configurator, then the participants are Secure again) ---------
if [[ $DO_PROBE -eq 1 ]]; then
  log "probe (a configurator session per participant; they are Secure again after ~5 s)"
  run_sm probe --insecure-if "$AIF" --secure-if "$SEC" --listen-if "$BIF" --id 0x123 --data 0A --listen 3 --probe --keys "$KEYS_FILE"
  check "probe: all three participants answer D0h, then a frame arrives" \
    bash -c "test $SM_RC -eq 0 && test \$(grep -c '^\[probe\] p12[012] answers: D0h' '$RUNDIR/probe.out') -eq 3 && grep -q 'arrived 1 of 1' '$RUNDIR/probe.out'"
fi

# --- 7. Participants healthy -------------------------------------------------------------------------------
ALIVE_OK=1
for pid in 120 121 122; do
  if ! kill -0 "${PIDS[$pid]}" 2>/dev/null; then
    fail "participant $pid is not running at end of test"
    ALIVE_OK=0
  fi
done
add_check "participants alive" "$([[ $ALIVE_OK -eq 1 ]] && echo PASS || echo FAIL)"
ERROR_OK=1
for pid in 120 121 122; do
  if grep -E " - ERROR - " "$RUNDIR/p$pid.log" | grep -qv -e "Storage not initialized" -e "Counter LSB mismatch" -e "wc_AesGcmDecrypt failed" -e "ASCON auth tag mismatch" -e "Invalid padding_size" -e "Failed to process secure message" -e "Invalid arguments.*random_bytes" -e "Failed to process message type 16"; then
    fail "participant $pid logged an ERROR line"
    ERROR_OK=0
  fi
done
add_check "no ERROR log lines" "$([[ $ERROR_OK -eq 1 ]] && echo PASS || echo FAIL)"

# --- 8. --setup on an empty network (the script runs the start lines and the configurator itself) ---------------
if [[ $DO_SETUP -eq 1 ]]; then
  log "stopping the participants; send_message.py --setup on an empty network"
  kill_participants
  PIDS=()
  sleep 0.5
  run_sm setup --setup --setup-dir "$RUNDIR/setup" --setup-sync-if "$SYNCIF" --insecure-if "$AIF" --secure-if "$SEC" \
    --listen-if "$BIF" --id 0x123 --data DEADBEEF --count 3 --listen 3 --keys "$KEYS_FILE" --out "$RUNDIR/setup.txt"
  check "--setup: started, provisioned, and 3 frames arrived" \
    bash -c "test $SM_RC -eq 0 && test \"\$(grep -c '^123 deadbeef ' '$RUNDIR/setup.txt')\" -eq 3 && grep -q '^\[setup\] ' '$RUNDIR/setup.out'"
  kill_participants
fi

# --- 9. Summary ------------------------------------------------------------------------------------------------------
echo
echo "===== run_e2e_send_message.sh summary ====="
for i in "${!CHECK_NAMES[@]}"; do
  printf "%-80s %s\n" "${CHECK_NAMES[$i]}" "${CHECK_RESULTS[$i]}"
done
echo
echo "RUNDIR: $RUNDIR"
if [[ $OVERALL_RC -eq 0 ]]; then
  echo "RESULT: PASS"
else
  echo "RESULT: FAIL"
fi

exit $OVERALL_RC
