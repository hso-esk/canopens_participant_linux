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

# Real capture for the Wireshark dissector (opt-in, manual: rewrites tests/wireshark/fixtures); see usage().

set -uo pipefail

usage() {
  cat <<'EOF'
Real capture for the Wireshark dissector (opt-in, manual: it rewrites the fixtures in tests/wireshark/fixtures)
The replay of the recorded fixtures is tests/run_wireshark_dissector_test.sh (ctest wireshark_dissector)

Runs the tests/run_e2e.sh scenario (participants 120 Sync role, 121, 122;
provisioning with the Python configurator; CANopen traffic through 121),
captures the secure bus and the three insecure buses with capture_can.py
(unprivileged CAN_RAW socket, no dumpcap or candump needed), then checks
the capture with wireshark/spsec.lua: no malformed frames or expert
errors, no reserved/unknown control plane messages, every vcan secure bus
frame dissected as SPsec, and a minimum count per message type.

The interfaces must exist (they need root to create):
  sudo ./setup_vcan.sh 19        # vcan0..vcan19, MTU 72
Defaults use vcan16..vcan19 so that a run_e2e.sh on vcan0..vcan3 is not
disturbed; override with SPSEC_WS_SECURE_IF / SPSEC_WS_INSECURE_IFS.

Usage: tests/wireshark_live_capture.sh [--keep] [--update-fixture] [--keylog FILE]
  --update-fixture  copy the capture to tests/wireshark/fixtures/ (replayed by ctest)
  --keylog FILE     the configurator appends its sessions to FILE (SPSEC_KEYLOGFILE, a
                    Wireshark key log: decrypts the capture, keep it private)
Environment: SPSEC_BUILD_DIR (default build), SPSEC_PYTHON (a python3 with
  python-can and pycryptodome, default python3), SPSEC_WS_SECURE_IF (vcan16),
  SPSEC_WS_INSECURE_IFS ("vcan17 vcan18 vcan19").
EOF
}

E2E_LINUX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$E2E_LINUX_DIR/participant_env.sh"
SCRIPT_DIR="$REPO_ROOT/tests/wireshark"      # capture_can.py, spsec_dissector_test.py and fixtures/ stay in the participant repository
BUILD_DIR="${SPSEC_BUILD_DIR:-$REPO_ROOT/build}"
PARTICIPANT_BIN="$BUILD_DIR/spsec_participant"
CONFIGURATOR_CLI="$CONFIGURATOR_DIR/spsec_cli.py"
KEYS_FILE="$REPO_ROOT/tests/example_keys.txt"
PY="${SPSEC_PYTHON:-python3}"
SEC_IF="${SPSEC_WS_SECURE_IF:-vcan16}"
read -r -a INS_IFS <<< "${SPSEC_WS_INSECURE_IFS:-vcan17 vcan18 vcan19}"
KEEP=0
UPDATE=0
KEYLOG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP=1; shift ;;
    --update-fixture) UPDATE=1; shift ;;
    --keylog) KEYLOG="${2:?--keylog needs a file}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

log() { echo "[ws-live] $*"; }

if [[ ${#INS_IFS[@]} -ne 3 ]]; then
  echo "[ws-live] SPSEC_WS_INSECURE_IFS needs three interfaces" >&2
  exit 1
fi
for ifc in "$SEC_IF" "${INS_IFS[@]}"; do
  if ! ip link show "$ifc" &>/dev/null; then
    echo "[ws-live] SKIP: $ifc missing. Create it (root): sudo $REPO_ROOT/setup_vcan.sh 19" >&2
    exit 77
  fi
done
if [[ ! -x "$PARTICIPANT_BIN" ]]; then
  echo "[ws-live] $PARTICIPANT_BIN not found (build first or set SPSEC_BUILD_DIR)" >&2
  exit 1
fi
if ! "$PY" -c "import can, Crypto" 2>/dev/null; then
  echo "[ws-live] SKIP: $PY lacks python-can/pycryptodome; set SPSEC_PYTHON" >&2
  exit 77
fi
command -v tshark >/dev/null || { echo "[ws-live] tshark not installed" >&2; exit 1; }

RUNDIR="$(mktemp -d /tmp/spsec_ws_live.XXXXXX)"
CAPDIR="$RUNDIR/capture"
mkdir -p "$CAPDIR"
export SPSEC_STORAGE_PATH="$RUNDIR/data"
declare -A PIDS
CAP_PID=""

cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
  done
  [[ -n "$CAP_PID" ]] && kill "$CAP_PID" 2>/dev/null
  wait 2>/dev/null
  if [[ $KEEP -eq 0 ]]; then rm -rf "$RUNDIR"; else log "kept $RUNDIR"; fi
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

log "capturing $SEC_IF ${INS_IFS[*]} (RUNDIR=$RUNDIR)"
python3 "$SCRIPT_DIR/capture_can.py" --out "$CAPDIR" "$SEC_IF" "${INS_IFS[@]}" > "$RUNDIR/capture.log" 2>&1 &
CAP_PID=$!
sleep 0.5

"$PARTICIPANT_BIN" -t -s "$SEC_IF" -i "${INS_IFS[0]}" -p 120 -l info > "$RUNDIR/p120.log" 2>&1 &
PIDS[120]=$!
"$PARTICIPANT_BIN" -s "$SEC_IF" -i "${INS_IFS[1]}" -p 121 -l info > "$RUNDIR/p121.log" 2>&1 &
PIDS[121]=$!
"$PARTICIPANT_BIN" -s "$SEC_IF" -i "${INS_IFS[2]}" -p 122 -l info > "$RUNDIR/p122.log" 2>&1 &
PIDS[122]=$!
for pid in 120 121 122; do
  wait_for_log "$RUNDIR/p$pid.log" "Starting main loop" 10 || { echo "[ws-live] participant $pid did not start" >&2; exit 1; }
done

if [[ -n "$KEYLOG" ]]; then export SPSEC_KEYLOGFILE="$KEYLOG"; fi
for pid in 120 121 122; do
  log "provisioning participant $pid"
  if ! "$PY" "$CONFIGURATOR_CLI" -i "$SEC_IF" -p "$pid" -k "$KEYS_FILE" > "$RUNDIR/cfg$pid.log" 2>&1; then
    echo "[ws-live] configurator failed for $pid (see $RUNDIR/cfg$pid.log)" >&2
    exit 1
  fi
done
for pid in 121 122; do
  wait_for_log "$RUNDIR/p$pid.log" "set SECURE state" 20 || log "participant $pid not SECURE after 20 s"
done

log "CANopen traffic on ${INS_IFS[1]}"
"$PY" "$REPO_ROOT/tests/send_canopen_data.py" --channel "${INS_IFS[1]}" --node-id 0x01 --gap 0.05 \
  > "$RUNDIR/tx.log" 2>&1
log "waiting 12 s for Sync Time and Heartbeat broadcasts"
sleep 12

for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
PIDS=()
sleep 0.5
kill "$CAP_PID" 2>/dev/null
wait "$CAP_PID" 2>/dev/null
CAP_PID=""
cat "$RUNDIR/capture.log"

# Expectations for the checker (spsec_dissector_test.py --fixtures).
python3 - "$CAPDIR" "$SEC_IF" "${INS_IFS[@]}" <<'PYEOF'
import json, os, shutil, sys
capdir, sec, ins = sys.argv[1], sys.argv[2], sys.argv[3:]
base = {"spsec.auth_only": "FALSE", "spsec.heur_loose": "TRUE"}
unknown = {"Reserved/unknown control plane message": 0}
session = ["Client Hello Request", "Server Hello Response", "Client Finished Request",
           "Server Finished Response", "Client Read Initiate Request", "Server Read Initiate Response",
           "Client Read Segment Request", "Server Read Segment Response",
           "Client Write Initiate Request", "Server Write Initiate Response",
           "Client Write Segment Request", "Server Write Segment Response",
           "Client Terminate Request", "Server Terminate Response",
           "Client Parameter Authentication Request", "Server Parameter Authentication Response",
           "Sync Time Broadcast", "Secure Heartbeat Broadcast", "AppData"]
caps = []
shutil.move(os.path.join(capdir, f"{sec}.pcap"), os.path.join(capdir, "e2e_secure_bus.pcap"))
# Secure bus: every frame must be SPsec; data plane is decoded in the standard-ID range only (SPsec302 v1.42),
# so a 29-bit data plane frame shows as "(not SPsec)" and fails.
caps.append({"file": "e2e_secure_bus.pcap",
             "prefs": dict(base, **{"spsec.dp_ranges_std": "0x000-0x7FF",
                                    "spsec.dp_ranges_ext": ""}),
             "min_counts": {k: 1 for k in session},
             "max_counts": dict(unknown, **{"(not SPsec)": 0})})
for i, ifc in enumerate(ins):
    name = f"e2e_insecure_p{120 + i}.pcap"
    shutil.move(os.path.join(capdir, f"{ifc}.pcap"), os.path.join(capdir, name))
    caps.append({"file": name, "prefs": dict(base, **{"spsec.dp_ranges_std": "", "spsec.dp_ranges_ext": ""}),
                 "min_counts": {"Internal SPsec Event": 1}, "max_counts": unknown})
with open(os.path.join(capdir, "e2e_capture.json"), "w") as fh:
    json.dump({"_comment": "Recorded by tests/wireshark_live_capture.sh",
               "captures": caps}, fh, indent=2)
    fh.write("\n")
PYEOF

python3 "$SCRIPT_DIR/spsec_dissector_test.py" --dissector "$REPO_ROOT/wireshark/spsec.lua" \
  --fixtures "$CAPDIR" --only-fixtures
rc=$?
if [[ $rc -eq 0 && $UPDATE -eq 1 ]]; then
  mkdir -p "$SCRIPT_DIR/fixtures"
  cp "$CAPDIR"/e2e_*.pcap "$CAPDIR"/e2e_capture.json "$SCRIPT_DIR/fixtures/"
  log "fixture updated in $SCRIPT_DIR/fixtures"
fi
exit $rc
