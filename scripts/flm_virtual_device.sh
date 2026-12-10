#!/usr/bin/env bash
# The FLM virtual device: the update target of FLM, this participant (built with FLM) on virtual CAN, with the memory layout of the LPC55S16 board, so the
# board's firmware image installs on it like on the board (swap, trial, confirm). No board needed. The learn command of the
# flm-backend-hawkbit and flm-backend-mender repositories ("python3 main.py learn") prints the steps that use it.
#
#   scripts/flm_virtual_device.sh [options] start --psk-file F --kek-file F   build the participant if missing (cmake, FLM), start it
#                              (PID 121, vcan5 secure bus, vcan6 device side), provision it, wait until it answers. It stays attached
#                              to this terminal and shows the log live: Ctrl+C or closing the terminal stops the device (use a
#                              terminal of its own). Running already (--detach, another terminal): attaches to it. It shows the
#                              events (as logs --events); --full: every line of the log
#   scripts/flm_virtual_device.sh [options] start --detach --psk-file F --kek-file F   the same, unattached: the device runs in the
#                              background until stop or reset, the command returns; running already: says so
#   scripts/flm_virtual_device.sh [options] status    running or not, the installed version read over the bus (read-only); stopped
#                              (exit 1): the version of its storage as read at its last stop or run (0: no storage, the factory state)
#   scripts/flm_virtual_device.sh [options] logs      the end of the participant's log (logs -f: follow). logs --events: only the
#                              events (FLM: staging, reset, swap, trial, confirm, receipt; warnings, errors), the whole log; with -f: follow
#   scripts/flm_virtual_device.sh [options] stop      stop it (the storage stays: the installed version survives a restart)
#   scripts/flm_virtual_device.sh [options] reset     stop it and delete the storage: the version is back to the factory state
# Options: --pid N (121)  --if IF (vcan5)  --insecure-if IF (vcan6)  --dir DIR (default: out/flm-virtual-device of this repository,
#          else ~/.cache/flm-virtual-device when that is not writable; holds the build, the storage and the log)
#          --psk-file F, --kek-file F: the device's FLM keys (hex files; "python3 main.py service add-device ID" of a backend writes
#          out/agent/keys/ID.psk.hex and ID.kek.hex: the same files, so that the device and the FLM SUIT service share them).
#          The key values are never printed.
# Bus key file: SPSEC_KEYS_FILE, default tests/example_keys.txt of this repository. Python: PY, else the configurator's .venv, else python3
# (python-can, pycryptodome). The Python configurator: tests/configurator_env.sh (SPSEC_CONFIGURATOR_SRC, the submodule canopens_configurator_python, the sibling checkout).
# Needs vcan5 and vcan6 (this script never runs sudo: it prints the command, exit 2). Exit 2 also when another participant with the
# same PID already listens on the same interface (an E2E run or a demo): never start both.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd -P)"

usage() { awk 'NR > 1 && /^set -euo/ { exit } NR > 1' "$REPO_ROOT/scripts/flm_virtual_device.sh"; }
die() { echo "flm_virtual_device: $*" >&2; exit 2; }

PID_DEV=121 IF=vcan5 INS=vcan6 DIR="" PSK="" KEK="" DETACH=0 EVENTS=0 FULL=0 cmd="" rest=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --detach|-d) DETACH=1; shift ;;
        --events) EVENTS=1; shift ;;
        --full) FULL=1; shift ;;
        --pid|--if|--insecure-if|--dir|--psk-file|--kek-file)
            [[ $# -ge 2 ]] || die "$1 needs a value"
            case "$1" in --pid) PID_DEV="$2" ;; --if) IF="$2" ;; --insecure-if) INS="$2" ;; --dir) DIR="$2" ;; --psk-file) PSK="$2" ;; --kek-file) KEK="$2" ;; esac
            shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) if [[ -n "$cmd" ]]; then rest+=("$1"); shift; else usage >&2; die "unknown option $1"; fi ;;
        *) if [[ -z "$cmd" ]]; then cmd="$1"; else rest+=("$1"); fi; shift ;;
    esac
done
case "$cmd" in start|status|logs|stop|reset) ;; "") usage >&2; die "a command is needed: start | stop | status | logs | reset" ;; *) usage >&2; die "unknown command $cmd" ;; esac
[[ "$PID_DEV" =~ ^[0-9]+$ ]] && (( PID_DEV >= 1 && PID_DEV <= 127 )) || die "--pid must be a number from 1 to 127 (got '$PID_DEV')"
for n in "$IF" "$INS"; do [[ "$n" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "not an interface name: '$n'"; done
[[ "$IF" != "$INS" ]] || die "--if and --insecure-if must differ"
if [[ -z "$DIR" ]]; then
    DIR="$REPO_ROOT/out/flm-virtual-device"
    mkdir -p "$DIR" 2>/dev/null && [[ -w "$DIR" ]] || DIR="$HOME/.cache/flm-virtual-device"
fi
[[ "$DIR" != / ]] || die "--dir must not be /"
[[ "$DIR" = /* ]] || DIR="$PWD/$DIR"
DIR="${DIR%/}"
abs() { [[ "$1" = /* ]] && printf '%s' "$1" || printf '%s' "$PWD/$1"; }

RUN="$DIR/run" LOG="$DIR/participant.log" PIDFILE="$DIR/participant.pid"
BIN="${VIRTUAL_DEVICE_BIN:-$DIR/build/spsec_participant}"
KEYS_FILE="${SPSEC_KEYS_FILE:-$REPO_ROOT/tests/example_keys.txt}"
say() { printf '== %s\n' "$*"; }
# The events of the log: FLM (staging, reset, swap, trial, confirm, receipt), the start, warnings and errors; not the time sync
# requests and the state changes of every session (a version read every 30 s writes them).
EVENTS_RE='participant_flm|Device reset|Starting main loop| - (WARNING|ERROR|CRITICAL) - '
NOISE_RE='Sent time sync request|State transition: (Waiting -> Configuration|Configuration -> Waiting)'
events() { grep -a --line-buffered -E "$EVENTS_RE" | grep -a --line-buffered -v -E "$NOISE_RE" || true; }

own_pid() {         # the pid of the participant this directory started, if it still runs
    local p; [[ -f "$PIDFILE" ]] || return 1
    p="$(cat "$PIDFILE" 2>/dev/null)" || return 1
    [[ "$p" =~ ^[0-9]+$ ]] && kill -0 "$p" 2>/dev/null || return 1
    # A stale pid file can name a recycled pid: it must still be a spsec_participant (never signal anything else).
    local exe; exe="$(tr '\0' '\n' < "/proc/$p/cmdline" 2>/dev/null | head -n1)"
    [[ "$exe" == *spsec_participant ]] || { rm -f "$PIDFILE"; return 1; }
    printf '%s' "$p"
}
foreign_pid() {     # another participant with this PID on this interface (E2E, demo): its pid
    local own p args s id; own="$(own_pid || true)"
    while read -r p args; do
        [[ -n "$p" && "$p" != "$own" ]] || continue
        set -- $args
        [[ "${1:-}" == *spsec_participant ]] || continue
        shift; s="" id=""
        while [[ $# -gt 0 ]]; do case "$1" in -s) s="${2:-}"; shift ;; -p) id="${2:-}"; shift ;; esac; shift; done
        if [[ "$s" == "$IF" && "$id" == "$PID_DEV" ]]; then printf '%s' "$p"; return 0; fi
    done < <(ps -eo pid=,args= 2>/dev/null || true)
    return 1
}
need_vcan() {
    local i miss=0
    for i in "$IF" "$INS"; do ip link show "$i" >/dev/null 2>&1 || { echo "MISSING: $i" >&2; miss=1; }; done
    if (( miss )); then
        echo "the virtual CAN interfaces are not there. Create them (this script never runs sudo):" >&2
        echo "  sudo modprobe vcan && sudo $REPO_ROOT/setup_vcan.sh 11" >&2
        exit 2
    fi
}
configurator() {    # CONFIGURATOR_SRC, CONFIGURATOR_DIR (stops with exit 2 and a message when the library is missing); PY
    REPO_ROOT="$REPO_ROOT" source "$REPO_ROOT/tests/configurator_env.sh"
    if [[ -z "${PY:-}" ]]; then
        if [[ -x "$CONFIGURATOR_DIR/.venv/bin/python" ]]; then PY="$CONFIGURATOR_DIR/.venv/bin/python"
        elif [[ -x "$HOME/.cache/flm-env/bin/python3" ]]; then PY="$HOME/.cache/flm-env/bin/python3"
        else PY="$(command -v python3 || true)"; fi
    fi
    [[ -n "$PY" ]] || die "no Python found (PY)"
}
read_version() {    # the installed version over the bus: a session with the Integrator Key and the read-only D3h status; a number, or fails
    PYTHONDONTWRITEBYTECODE=1 "$PY" -I - "$CONFIGURATOR_SRC" "$IF" "$PID_DEV" "$KEYS_FILE" 2>/dev/null <<'PYEOF' | tail -1 | grep -E '^[0-9]+$'
import sys, time
src, iface, pid, keys = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
sys.path.insert(0, src)
from spsec_configurator.core import logging_util
logging_util.configure_logging("error")
from spsec_configurator.core import code_update as cu, configurator as co, spsec_definitions as defs
cfg = co.configurator_init(iface, keys)
try:
    end = time.monotonic() + 8
    while co.configurator_start_session(cfg, pid, defs.SPSEC_KEY_SELECTOR_INTEGRATOR_KEY, 2.0) < 0:
        if time.monotonic() > end:
            sys.exit(3)
        time.sleep(0.5)
    st = cu.read_flm_status(cfg, pid)
    co.configurator_terminate_session(cfg, pid)
    if not st or not st.available:
        sys.exit(3)
    print(st.installed_version)
finally:
    co.configurator_destroy(cfg)
PYEOF
}
save_version() {   # $1: the version just read over the bus; kept in the storage directory for status while stopped
    [[ "$1" =~ ^[0-9]+$ && -d "$RUN/data" ]] && printf '%s\n' "$1" > "$RUN/installed_version" || true
}
stored_version() {  # stopped: the installed version of the storage, without the bus; 0 without storage (factory state); fails when unknown
    local flash="$RUN/data/$PID_DEV/flm_flash.bin" saved="" logged=""
    [[ -f "$flash" ]] || { echo 0; return 0; }
    [[ -f "$RUN/installed_version" ]] && saved="$(grep -E -m1 '^[0-9]+$' "$RUN/installed_version" || true)"
    # the log of the last run, when it ran on this storage: its last "installed version N" (boot line, install receipt)
    if [[ -f "$LOG" ]] && grep -a -q -F "flash $flash " "$LOG"; then
        logged="$(grep -a -o -E 'installed version [0-9]+' "$LOG" | tail -1 | grep -o -E '[0-9]+$' || true)"
    fi
    [[ -n "$saved$logged" ]] || return 1
    saved="${saved:-0}" logged="${logged:-0}"
    echo $(( saved > logged ? saved : logged ))
}
stop_own() {
    local p v; p="$(own_pid || true)"
    if [[ -n "$p" ]]; then
        # the version it runs, read before it stops: status tells it while the device is stopped (best effort, a few seconds at most)
        v="$( (configurator >/dev/null 2>&1 && read_version) 2>/dev/null || true)"
        save_version "$v"
        kill "$p" 2>/dev/null || true
        for _ in $(seq 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
        if kill -0 "$p" 2>/dev/null; then kill -9 "$p" 2>/dev/null || true; fi
        echo "stopped (pid $p)"
    else
        echo "not running"
    fi
    rm -f "$PIDFILE"
}
build() {
    command -v cmake >/dev/null || die "cmake is needed to build the participant (CMake >= 3.20, a C compiler, ninja or make)"
    [[ -f "$REPO_ROOT/external/flm-core/include/flm/flm_envelope.h" && -f "$REPO_ROOT/external/mbedtls/CMakeLists.txt" ]] ||
        die "the submodules are missing: git -C $REPO_ROOT submodule update --init external/flm-core external/mbedtls common platform spsec_participant spsec_can_protocol"
    say "building the participant with FLM, layout lpc55s16 (log: $DIR/build.log)"
    local path; path="$(echo "$PATH" | tr ':' '\n' | grep -v -i conda | paste -sd:)"      # a conda linker breaks the build
    ( export PATH="$path"
      cmake -S "$REPO_ROOT" -B "$DIR/build" -DCMAKE_BUILD_TYPE=Release -DSPSEC_CRYPTO_BACKEND=mbedtls -DSPSEC_WITH_FLM=ON -DSPSEC_FLM_LAYOUT=lpc55s16 &&
      cmake --build "$DIR/build" -j"$(nproc)" --target spsec_participant ) >"$DIR/build.log" 2>&1 ||
        { tail -20 "$DIR/build.log" >&2; echo "flm_virtual_device: the build failed (full log: $DIR/build.log)" >&2; exit 1; }
    [[ -x "$BIN" ]] || die "the build made no $BIN"
}

start_device() {   # start (attached or --detach): the checks, build if missing, start in the background, provision once, wait until it answers
    [[ -n "$PSK" && -n "$KEK" ]] || die "$cmd needs --psk-file F and --kek-file F (hex key files of the device; python3 main.py service add-device ID of a backend writes them)"
    PSK="$(abs "$PSK")" KEK="$(abs "$KEK")"
    [[ -f "$PSK" ]] || die "--psk-file: $PSK does not exist"
    [[ -f "$KEK" ]] || die "--kek-file: $KEK does not exist"
    need_vcan
    if f="$(foreign_pid)"; then
        echo "another SPsec participant with PID $PID_DEV already listens on $IF (pid $f): an E2E run or a demo." >&2
        echo "Two participants on one bus would answer each other's requests: stop that one first." >&2
        exit 2
    fi
    configurator
    [[ -f "$KEYS_FILE" ]] || die "the bus key file $KEYS_FILE does not exist (SPSEC_KEYS_FILE)"
    mkdir -p "$DIR"
    [[ -x "$BIN" ]] || build
    mkdir -p "$RUN"
    [[ -f "$RUN/public_auth_key.hex" ]] || printf 'a1%.0s' $(seq 32) > "$RUN/public_auth_key.hex"
    say "participant PID $PID_DEV (secure bus $IF, device side $INS, layout lpc55s16)"
    env SPSEC_STORAGE_PATH="$RUN/data" SPSEC_PUBLIC_AUTH_KEY_FILE="$RUN/public_auth_key.hex" SPSEC_CODE_UPDATE_ENABLED=1 \
        SPSEC_FLM_LAYOUT=lpc55s16 SPSEC_FLM_PSK_FILE="$PSK" SPSEC_FLM_KEK_FILE="$KEK" \
        "$BIN" -b -s "$IF" -i "$INS" -p "$PID_DEV" -l info >"$LOG" 2>&1 &
    echo $! > "$PIDFILE"
    for _ in $(seq 100); do grep -q "Starting main loop" "$LOG" 2>/dev/null && break; kill -0 "$(cat "$PIDFILE")" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$(cat "$PIDFILE")" 2>/dev/null || { tail -10 "$LOG" >&2; rm -f "$PIDFILE"; echo "flm_virtual_device: the participant stopped at start (log: $LOG)" >&2; exit 1; }
    if [[ ! -f "$RUN/provisioned" ]]; then
        say "provisioning with the bus keys $KEYS_FILE"
        PYTHONPATH="$CONFIGURATOR_SRC" timeout 300 "$PY" -m spsec_configurator.cli.group_cli \
            -i "$IF" -k "$KEYS_FILE" -c "$RUN/groups_config.json" provision-discovered --start-pid "$PID_DEV" --end-pid "$PID_DEV" \
            >"$DIR/provision.log" 2>&1 || true
        grep -q "1/1 device(s) provisioned" "$DIR/provision.log" || { tail -5 "$DIR/provision.log" >&2; echo "flm_virtual_device: provisioning failed (log: $DIR/provision.log)" >&2; exit 1; }
        : > "$RUN/provisioned"
    fi
    v=""
    for _ in $(seq 20); do v="$(read_version || true)"; [[ -n "$v" ]] && break; sleep 0.5; done
    [[ -n "$v" ]] || { echo "flm_virtual_device: the participant does not answer on $IF (log: $LOG)" >&2; exit 1; }
    save_version "$v"
    echo "virtual device running: pid $(cat "$PIDFILE"), PID $PID_DEV on $IF"
    echo "log: $LOG"
    echo "installed version: $v"
}

case "$cmd" in
start)
    [[ -n "$PSK" && -n "$KEK" ]] || die "start needs --psk-file F and --kek-file F (hex key files of the device; python3 main.py service add-device ID of a backend writes them)"
    need_vcan
    if (( DETACH )); then
        if p="$(own_pid)"; then
            configurator
            echo "already running: pid $p, log $LOG"
            v="$(read_version || true)"; echo "installed version: ${v:-not answering yet}"
            exit 0
        fi
        start_device
        exit 0
    fi
    # Attached: the device lives as long as this command. Ctrl+C, closing the terminal (SIGHUP) or a kill stops it; stop or
    # reset from another terminal stops it too, and then this command ends. A device already running (start --detach, or
    # another terminal) is attached to, not started again: from then on this terminal stops it too.
    from="+1"
    if p="$(own_pid)"; then
        need_vcan
        configurator
        v="$(read_version || true)"
        say "already running: pid $p, PID $PID_DEV on $IF, installed version ${v:-not answering yet}; attaching to it"
        from=40
    else
        start_device
    fi
    trap 'trap - HUP INT TERM; stop_own >/dev/null 2>&1 || true; exit 0' HUP INT TERM
    if (( FULL )); then
        say "attached to this terminal; Ctrl+C or closing the terminal stops the device. The log, live (every line):"
        tail -n "$from" -f --pid="$(cat "$PIDFILE")" "$LOG" &
    else
        say "attached to this terminal; Ctrl+C or closing the terminal stops the device. The events, live (every line: --full, or logs -f):"
        tail -n +1 -f --pid="$(cat "$PIDFILE")" "$LOG" | events &
    fi
    wait $! || true
    trap - HUP INT TERM
    stop_own
    ;;
status)
    if p="$(own_pid)"; then
        configurator
        echo "running: pid $p, PID $PID_DEV on $IF (log $LOG)"
        v="$(read_version || true)"; save_version "$v"; echo "installed version: ${v:-no answer}"
        exit 0
    fi
    echo "not running"
    if v="$(stored_version)"; then
        echo "installed version: $v"
        if [[ -f "$RUN/data/$PID_DEV/flm_flash.bin" ]]; then echo "  (stopped: the version of its storage, as read at its last stop or run; start it to read it over the bus)"
        else echo "  (no storage: the factory state; start provisions it)"; fi
    else
        echo "installed version: unknown (stopped; its storage exists but neither a saved version nor a log of it is there)"
    fi
    exit 1
    ;;
logs)
    [[ -f "$LOG" ]] || die "no log yet ($LOG)"
    follow=0
    for a in "${rest[@]}"; do case "$a" in -f) follow=1 ;; *) die "logs: unknown option $a (logs [-f] [--events])" ;; esac; done
    if (( EVENTS )); then
        if (( follow )); then tail -n +1 -f "$LOG" | events; else events < "$LOG"; fi
        exit 0
    fi
    if (( follow )); then exec tail -f "$LOG"; fi
    tail -40 "$LOG"
    ;;
stop)
    stop_own
    ;;
reset)
    stop_own
    rm -rf -- "$RUN"
    echo "storage deleted ($RUN): the installed version is the factory state again"
    ;;
esac
