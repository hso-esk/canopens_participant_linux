#!/usr/bin/env bash
# Argument handling and refusals of scripts/flm_virtual_device.sh, with fake ip and ps programs (no CAN interface, no build, no sudo).
set -uo pipefail
REPO_ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd -P)"
S="$REPO_ROOT/scripts/flm_virtual_device.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/d"
fails=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fails=$((fails + 1)); fi; }
# run ARGS...: stdout+stderr in $out, status in $rc
run() { out="$(PATH="$T/bin:$PATH" "$S" --dir "$T/d" "$@" 2>&1)"; rc=$?; }
fake() { printf '#!/bin/sh\n%s\n' "$2" > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
fake ip 'exit 0'                  # both interfaces exist
fake ps 'exit 0'                  # no other participant
echo k > "$T/psk"; echo k > "$T/kek"

run;                                    check "no command: exit 2"                  [ "$rc" = 2 ] && [[ "$out" == *"a command is needed"* ]]
run frobnicate;                         check "unknown command: exit 2"             [ "$rc" = 2 ] && [[ "$out" == *"unknown command"* ]]
run --bogus start;                      check "unknown option: exit 2"              [ "$rc" = 2 ] && [[ "$out" == *"unknown option"* ]]
run --pid 0 start;                      check "pid 0: exit 2"                       [ "$rc" = 2 ] && [[ "$out" == *"--pid"* ]]
run --pid abc status;                   check "pid abc: exit 2"                     [ "$rc" = 2 ]
run --if vcan5 --insecure-if vcan5 stop; check "same interfaces: exit 2"            [ "$rc" = 2 ] && [[ "$out" == *"must differ"* ]]
run --if;                               check "option without value: exit 2"        [ "$rc" = 2 ]
run --help;                             check "--help: exit 0, usage"               [ "$rc" = 0 ] && [[ "$out" == *"flm_virtual_device.sh"* ]]
run start;                              check "start without key files: exit 2"     [ "$rc" = 2 ] && [[ "$out" == *"--psk-file"* ]]
run start --psk-file "$T/nope" --kek-file "$T/kek"; check "missing psk file: exit 2" [ "$rc" = 2 ] && [[ "$out" == *"does not exist"* ]]
fake ip 'exit 1'
run start --psk-file "$T/psk" --kek-file "$T/kek"
check "no vcan: exit 2 and the sudo command, no sudo run" [ "$rc" = 2 ] && [[ "$out" == *"sudo modprobe vcan && sudo $REPO_ROOT/setup_vcan.sh 11"* ]]
fake ip 'exit 0'
fake ps 'echo "4242 /x/out/build-participant-flm/spsec_participant -b -s vcan5 -i vcan6 -p 121 -l info"'
run start --psk-file "$T/psk" --kek-file "$T/kek"
check "another participant with PID 121 on vcan5: exit 2" [ "$rc" = 2 ] && [[ "$out" == *"already listens on vcan5 (pid 4242)"* ]]
fake ps 'echo "4242 /x/spsec_participant -b -s vcan7 -i vcan8 -p 121 -l info"; echo "4243 /x/spsec_participant -b -s vcan5 -i vcan6 -p 122"'
run start --psk-file "$T/psk" --kek-file "$T/kek"
nocoll() { [[ "$out" != *"already listens"* ]]; }
check "another bus or PID is no collision (goes on to the configurator check)" nocoll
fake ps 'exit 0'
run status;                             check "status, not running: exit 1"         [ "$rc" = 1 ] && [[ "$out" == *"not running"* ]]
run stop;                               check "stop, not running: exit 0"           [ "$rc" = 0 ] && [[ "$out" == *"not running"* ]]
mkdir -p "$T/d/run/data" "$T/d/build"; echo x > "$T/d/run/data/flm_flash.bin"; echo x > "$T/d/build/keep"
run reset;                              check "reset: storage deleted, build kept"  [ "$rc" = 0 ] && [ ! -e "$T/d/run" ] && [ -f "$T/d/build/keep" ]
run --pid 128 start;                    check "pid 128: exit 2 (the participant accepts 1-127)" [ "$rc" = 2 ] && [[ "$out" == *"1 to 127"* ]]
# A stale pid file naming an unrelated process must neither be signalled nor reported as running.
sleep 300 & other=$!; echo "$other" > "$T/d/participant.pid"
run stop;                               check "stop: stale pid of an unrelated process is left alone" [ "$rc" = 0 ] && kill -0 "$other" 2>/dev/null && [ ! -e "$T/d/participant.pid" ]
kill "$other" 2>/dev/null; wait "$other" 2>/dev/null
(exec -a "$T/bin/spsec_participant" bash -c 'while :; do sleep 1; done') & sp=$!
# until the exec has happened (a busy machine can take longer than a fixed sleep): before it, stop rightly sees no participant
for _ in $(seq 100); do [[ "$(tr '\0' '\n' < "/proc/$sp/cmdline" 2>/dev/null | head -n1)" == *spsec_participant ]] && break; sleep 0.05; done
echo "$sp" > "$T/d/participant.pid"
run stop;                               check "stop: kills the participant of the directory" [ "$rc" = 0 ] && ! kill -0 "$sp" 2>/dev/null && [ ! -e "$T/d/participant.pid" ]
kill "$sp" 2>/dev/null; wait "$sp" 2>/dev/null
# start (attached): the device in the terminal, stopped with it. Fakes: the participant (a loop that logs "Starting main loop"), the Python
# of the version read (prints 5); already provisioned, so no configurator call.
cat > "$T/bin/spsec_participant" <<'EOF'
#!/usr/bin/env bash
echo "Starting main loop"; echo "1 - CRITICAL - part_loop_waiting - Sent time sync request"
exec -a "$0" bash -c 'while :; do sleep 0.2; done'
EOF
chmod +x "$T/bin/spsec_participant"
printf '#!/bin/sh\ncat >/dev/null; echo 5\n' > "$T/bin/fakepy"; chmod +x "$T/bin/fakepy"
mkdir -p "$T/d/run"; : > "$T/d/run/provisioned"
keys="$T/keys.txt"; echo "integrator_key:00" > "$keys"
# a job started with & ignores SIGINT (no job control); env --default-signal=INT gives it the terminal's Ctrl+C behaviour back
runbg() { PATH="$T/bin:$PATH" VIRTUAL_DEVICE_BIN="$T/bin/spsec_participant" PY="$T/bin/fakepy" SPSEC_KEYS_FILE="$keys" \
          env --default-signal=INT setsid "$S" --dir "$T/d" start --psk-file "$T/psk" --kek-file "$T/kek" > "$T/run.out" 2>&1 & rp=$!; }
started() { for _ in $(seq 50); do [ -s "$T/d/participant.pid" ] && grep -q "Starting main loop" "$T/run.out" && return 0; sleep 0.1; done; return 1; }
gone() { for _ in $(seq 50); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
for sig in HUP INT; do
    runbg
    if started; then
        dp="$(cat "$T/d/participant.pid")"
        check "start: the device runs attached, its events are shown in the terminal, not the noise ($sig test)" kill -0 "$dp" && ! grep -q "time sync" "$T/run.out"
        kill -"$sig" "$rp"
        what=$([ "$sig" = HUP ] && echo "the terminal closed" || echo "Ctrl+C")
        check "start: SIG$sig ($what) stops the device and ends start" gone "$dp" && gone "$rp" && [ ! -e "$T/d/participant.pid" ]
    else
        check "start: started (output: $(tr '\n' ' ' < "$T/run.out"))" false
    fi
    kill "$rp" 2>/dev/null; wait "$rp" 2>/dev/null
done
runbg
if started; then
    dp="$(cat "$T/d/participant.pid")"
    run stop
    check "stop from another terminal: the device stops and start ends" [ "$rc" = 0 ] && gone "$dp" && gone "$rp"
fi
kill "$rp" 2>/dev/null; wait "$rp" 2>/dev/null
detached() { out="$(PATH="$T/bin:$PATH" VIRTUAL_DEVICE_BIN="$T/bin/spsec_participant" PY="$T/bin/fakepy" SPSEC_KEYS_FILE="$keys" \
             timeout 20 "$S" --dir "$T/d" start --detach --psk-file "$T/psk" --kek-file "$T/kek" 2>&1)"; rc=$?; }
detached
dp="$(cat "$T/d/participant.pid" 2>/dev/null)"
check "start --detach: returns (exit 0), the device runs on in the background" [ "$rc" = 0 ] && [[ "$out" == *"installed version: 5"* ]] && [ -n "$dp" ] && kill -0 "$dp"
detached
check "start --detach while it runs: exit 0, says already running" [ "$rc" = 0 ] && [[ "$out" == *"already running: pid $dp"* ]]
runbg
attached() { for _ in $(seq 50); do grep -q "attached to this terminal" "$T/run.out" && return 0; sleep 0.1; done; return 1; }
check "start while it runs detached: attaches (no second device), shows the version and the log" \
    attached && [ "$(cat "$T/d/participant.pid")" = "$dp" ] && grep -q "already running: pid $dp" "$T/run.out" && grep -q "installed version 5" "$T/run.out" && grep -q "Starting main loop" "$T/run.out"
kill -HUP "$rp"
check "the attached terminal closed: the detached device is stopped too" gone "$dp" && gone "$rp"
wait "$rp" 2>/dev/null
# logs --events: the FLM lines, warnings and errors; no time sync requests, no session state changes
cat > "$T/d/participant.log" <<'EOF'
20:16:30.1 - CRITICAL - part_loop_waiting - Sent time sync request
20:16:30.2 - CRITICAL - participant_state - State transition: Waiting -> Configuration
20:16:30.3 - INFO - register_write_seg - D2h segment accepted (1064 / 87217 bytes staged)
20:16:30.4 - INFO - participant_flm - D2h: FLM staging of 87217 bytes started
20:16:38.5 - WARNING - part_register_operations - Device reset (7Dh): restarting
20:16:38.6 - CRITICAL - participant_flm - FLM swap: running slot A, on trial (confirmed after the self-test), installed version 0
20:16:48.5 - CRITICAL - participant_flm - FLM: trial image confirmed (self-test passed)
20:16:49.0 - ERROR - x - something failed
20:16:49.1 - CRITICAL - participant_state - State transition: Configuration -> Waiting
EOF
run logs --events
check "logs --events: staging, reset, swap, confirm, errors; not the time sync, the session states, the segments" \
    [ "$rc" = 0 ] && [ "$(printf '%s\n' "$out" | wc -l)" = 5 ] && [[ "$out" == *"staging of 87217"* ]] && [[ "$out" == *"trial image confirmed"* ]] \
    && [[ "$out" == *"something failed"* ]] && [[ "$out" != *"time sync"* ]] && [[ "$out" != *"State transition"* ]] && [[ "$out" != *"segment accepted"* ]]
run logs;                               check "logs: every line (the last 40)" [ "$rc" = 0 ] && [[ "$out" == *"time sync"* ]] && [[ "$out" == *"segment accepted"* ]]
run logs -x;                            check "logs with an unknown option: exit 2" [ "$rc" = 2 ]
# status while stopped: the version of the storage without the bus (learn proposes the next release from it)
rm -rf "$T/d/run"
run status;                             check "status, stopped, no storage: exit 1, installed version 0 (the factory state)" [ "$rc" = 1 ] && [[ "$out" == *"not running"* ]] && grep -qx "installed version: 0" <<<"$out"
mkdir -p "$T/d/run/data/121"; : > "$T/d/run/data/121/flm_flash.bin"
run status;                             check "status, stopped, storage without a saved version or its log: unknown" [ "$rc" = 1 ] && [[ "$out" == *"installed version: unknown"* ]]
printf '%s\n' "x - INFO - participant_flm - FLM enabled: flash $T/d/run/data/121/flm_flash.bin (layout lpc55s16, swap mode)" \
    "x - CRITICAL - participant_flm - FLM swap: running slot A, on trial (confirmed after the self-test), installed version 6" \
    "x - INFO - participant_flm - D5h: install receipt for installed version 7" > "$T/d/participant.log"
run status;                             check "status, stopped: the last installed version of the log of this storage (7)" [ "$rc" = 1 ] && grep -qx "installed version: 7" <<<"$out"
echo 9 > "$T/d/run/installed_version"
run status;                             check "status, stopped: the version saved at the last stop wins over an older log line (9)" [ "$rc" = 1 ] && grep -qx "installed version: 9" <<<"$out"
sed -i "s|$T/d/run/data/121|/other/data/121|" "$T/d/participant.log"; rm "$T/d/run/installed_version"
run status;                             check "status, stopped: a log of another storage is not used" grep -q "installed version: unknown" <<<"$out"
: > "$T/d/run/provisioned"
runbg
if started; then
    run stop
    saved5() { [ "$(cat "$T/d/run/installed_version" 2>/dev/null)" = 5 ]; }
    check "stop: the version read before the stop is saved (5)" saved5
    run status
    check "status after that stop: installed version 5" grep -qx "installed version: 5" <<<"$out"
else
    check "start for the stop test (output: $(tr '\n' ' ' < "$T/run.out"))" false
fi
kill "$rp" 2>/dev/null; wait "$rp" 2>/dev/null
rm -f "$T/d/participant.log"
[[ "$fails" == 0 ]] && echo "flm_virtual_device_args: all passed" || { echo "flm_virtual_device_args: $fails failed"; exit 1; }
