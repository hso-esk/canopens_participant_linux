#!/usr/bin/env python3

# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.

"""Send your own messages through an already set-up SPsec network (two Linux participants on vcan).

Concept (the same as the LPC serial bridge, with a CAN interface instead of a serial line): the INSECURE side of
participant A (spsec_participant -i, default vcan1) takes plain CAN FD frames, protects them with SPsec and puts them on
the secure bus (-s, default vcan0); a peer participant B decrypts them and outputs them on ITS insecure side (-i of B).
This script puts frames into A's insecure side and shows what arrives on B's insecure side, optionally also what is on
the secure bus (the ciphertext).

The script works on an ALREADY SET-UP network. It never provisions, flashes or changes keys. The preflight is read-only:
it checks that the interfaces are up, that the participants run (process table) and that they are SECURE (their log:
last "State transition"). If the network is not set up it prints the exact commands that set it up (the participant
start lines and the configurator) and exits with status 2. Only the explicit --setup runs them.

Frame rules of the participant (spsec_can_protocol/port/linux/can_interface.c, session_appdata.c):
  - only CAN FD frames are bridged (a classic CAN frame is dropped), so every frame is sent as CAN FD with BRS;
  - payload 0..48 bytes (SPSEC_DATA_PLANE_MAX_PAYLOAD, SPsec302 1.2); longer frames are refused by the participant;
  - identifier: 11-bit (0..0x7FF) as the CANopen data plane; 29-bit only with --extended, and not in the SPsec control
    plane ranges (the top bytes 02h, 06h, 0Ah, 12h, 1Ah, 1Eh);
  - the peer outputs the same identifier and data (a 29-bit identifier above 0x7FF comes out 29-bit).

Exit status: 0 ok (all sent frames arrived if a listen interface was given), 1 usage error, 2 network not set up,
3 frames did not arrive.
"""

import argparse
import collections
import getopt
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time

EX_OK, EX_USAGE, EX_NOT_SETUP, EX_NOT_ARRIVED = 0, 1, 2, 3

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)

CAN_EFF_FLAG = 0x80000000
CAN_RTR_FLAG = 0x40000000
CAN_ERR_FLAG = 0x20000000
CAN_EFF_MASK = 0x1FFFFFFF
CANFD_BRS = 0x01
SOL_CAN_RAW = 101
CAN_RAW_FILTER = 1
CAN_RAW_FD_FRAMES = 5
SO_TIMESTAMPNS = 35
CANFD_FRAME = struct.Struct("=IBBBB64s")   # struct canfd_frame, 72 bytes
CAN_FRAME_LEN = 16                         # struct can_frame (classic)
MAX_PAYLOAD = 48                           # SPSEC_DATA_PLANE_MAX_PAYLOAD
MAX_STD_ID = 0x7FF
# top bytes of 29-bit identifiers used by the SPsec control planes (spsec_protocol_can.c, internal_events.c)
RESERVED_TOP_BYTES = {0x02: "Sync broadcast", 0x06: "time sync response", 0x0A: "time sync request",
                      0x12: "secure heartbeat", 0x1A: "internal control plane", 0x1E: "external control plane"}
STATE_RE = re.compile(r"State transition: ([A-Za-z ]+?) -> ([A-Za-z ]+?)\s*$", re.M)
SECURE_OK = ("Secure",)
SECURE_WARN = ("Warning",)
SYNC_PID, FIRST_PID = 120, 121


# ---------------------------------------------------------------------------------------------------------------------
# small helpers

def parse_int(text):
    return int(text, 0)


def now():
    t = time.time()
    return time.strftime("%H:%M:%S", time.localtime(t)) + ".%03d" % int((t % 1) * 1000)


PRINT_LOCK = threading.Lock()


def out(msg=""):
    with PRINT_LOCK:
        print(msg, flush=True)


def err(msg):
    with PRINT_LOCK:
        print(msg, file=sys.stderr, flush=True)


def parse_hex(text):
    cleaned = re.sub(r"0x|[\s:,_-]", "", text, flags=re.I)
    if len(cleaned) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", cleaned):
        raise ValueError("not an even number of hex digits: %r" % text)
    return bytes.fromhex(cleaned)


def printable(data):
    if data and all(32 <= b < 127 for b in data):
        return data.decode("ascii")
    return None


def fmt_frame_id(can_id):
    return "0x%08X" % can_id if can_id > MAX_STD_ID else "0x%03X" % can_id


def check_id(can_id, extended):
    """Return an error text for an identifier the participant would not carry as data plane, else None."""
    if can_id < 0:
        return "identifier must not be negative"
    if can_id > CAN_EFF_MASK:
        return "identifier 0x%X does not fit 29 bits" % can_id
    if can_id > MAX_STD_ID and not extended:
        return ("identifier 0x%X is above 0x7FF: the data plane uses 11-bit identifiers; use --extended for a "
                "29-bit identifier" % can_id)
    if can_id > MAX_STD_ID and (can_id >> 24) in RESERVED_TOP_BYTES:
        return ("identifier 0x%08X is in the SPsec control plane range (top byte 0x%02X: %s); the peer would not "
                "treat it as data" % (can_id, can_id >> 24, RESERVED_TOP_BYTES[can_id >> 24]))
    return None


def check_payload(data):
    if len(data) > MAX_PAYLOAD:
        return ("payload of %d bytes is too long: a participant protects at most %d bytes per frame "
                "(SPsec302 1.2, SPSEC_DATA_PLANE_MAX_PAYLOAD)" % (len(data), MAX_PAYLOAD))
    return None


# ---------------------------------------------------------------------------------------------------------------------
# raw CAN FD sockets (standard library only)

def open_can(ifname, receive=True):
    s = socket.socket(socket.PF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
    s.setsockopt(SOL_CAN_RAW, CAN_RAW_FD_FRAMES, 1)
    if not receive:
        s.setsockopt(SOL_CAN_RAW, CAN_RAW_FILTER, b"")      # no filter at all: receive nothing
    else:
        try:
            s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        except OSError:
            pass
    s.bind((ifname,))
    return s


def send_frame(sock, can_id, data):
    flags_id = can_id | (CAN_EFF_FLAG if can_id > MAX_STD_ID else 0)
    sock.send(CANFD_FRAME.pack(flags_id, len(data), CANFD_BRS, 0, 0, data.ljust(64, b"\0")))


def recv_frame(sock, timeout):
    """(can_id, data, extended, is_fd, kernel_time) of the next frame, None on timeout, False on error/RTR frames."""
    r, _, _ = select.select([sock], [], [], timeout)
    if not r:
        return None
    raw, anc, _, _ = sock.recvmsg(CANFD_FRAME.size, 64)
    ts = time.time()
    for level, typ, payload in anc:
        if level == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS and len(payload) >= 16:
            sec, nsec = struct.unpack("=qq", payload[:16])     # struct timespec
            ts = sec + nsec / 1e9
    if len(raw) == CANFD_FRAME.size:
        cid, ln, _f, _, _, body = CANFD_FRAME.unpack(raw)
        is_fd = True
    elif len(raw) == CAN_FRAME_LEN:
        cid, ln = struct.unpack("=IB", raw[:5])
        body = raw[8:16]
        is_fd = False
    else:
        return False
    if cid & (CAN_ERR_FLAG | CAN_RTR_FLAG):
        return False
    return cid & CAN_EFF_MASK, bytes(body[:ln]), bool(cid & CAN_EFF_FLAG), is_fd, ts


# ---------------------------------------------------------------------------------------------------------------------
# preflight (read-only): interfaces, participant processes, participant state from the log

class Participant:
    def __init__(self, os_pid, argv):
        self.os_pid = os_pid
        self.argv = argv
        self.secure_if, self.insecure_if, self.pid, self.sync = "vcan0", "vcan1", 123, False
        try:
            opts, _ = getopt.gnu_getopt(argv[1:], "s:i:l:p:k:tcaAbw:", [
                "secure-if=", "insecure-if=", "log-level=", "id=", "keys_file=", "timesync", "chacha", "ascon",
                "auth-only", "bin-storage", "ts-validity-bits=", "sync-broadcast-wait=",
                "sync-broadcast-interval=", "csalt-regen="])
        except getopt.GetoptError:
            opts = []
        for o, v in opts:
            if o in ("-s", "--secure-if"):
                self.secure_if = v
            elif o in ("-i", "--insecure-if"):
                self.insecure_if = v
            elif o in ("-p", "--id"):
                try:
                    self.pid = int(v)
                except ValueError:
                    pass
            elif o in ("-t", "--timesync"):
                self.sync = True
        self.log_path = None
        for fd in (1, 2):
            try:
                target = os.readlink("/proc/%d/fd/%d" % (os_pid, fd))
            except OSError:
                continue
            if target.startswith("/") and os.path.isfile(target):
                self.log_path = target
                break
        self.state = log_state(self.log_path) if self.log_path else None

    def refresh(self):
        self.state = log_state(self.log_path) if self.log_path else None

    def describe(self):
        role = "Sync role" if self.sync else "participant"
        st = self.state if self.state else "state unknown (log not readable)"
        return "%s p%d (process %d): secure=%s insecure=%s: %s" % (role, self.pid, self.os_pid, self.secure_if,
                                                                    self.insecure_if, st)


def log_state(path):
    """Last state a participant logged ("State transition: X -> Y", CRITICAL level: in every log level), or None."""
    try:
        size = os.path.getsize(path)
        window = 1 << 20
        while True:
            with open(path, "rb") as f:
                f.seek(max(0, size - window))
                found = STATE_RE.findall(f.read().decode("utf-8", "replace"))
            if found:
                return found[-1][1].strip()
            if window >= size or window >= (256 << 20):
                return None
            window *= 4
    except OSError:
        return None


def find_participants():
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % entry, "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if argv and os.path.basename(argv[0]) == "spsec_participant":
            found.append(Participant(int(entry), argv))
    return sorted(found, key=lambda p: p.pid)


def iface_problem(name):
    base = "/sys/class/net/" + name
    if not os.path.isdir(base):
        return "interface %s does not exist (create the virtual CAN interfaces: sudo %s/setup_vcan.sh)" % (
            name, REPO_ROOT)
    try:
        with open(base + "/flags") as f:
            flags = int(f.read().strip(), 16)
        with open(base + "/mtu") as f:
            mtu = int(f.read().strip())
        with open(base + "/type") as f:
            typ = int(f.read().strip())
    except (OSError, ValueError):
        return None
    if typ != 280:          # ARPHRD_CAN
        return "interface %s is not a CAN interface" % name
    if not flags & 1:       # IFF_UP
        return "interface %s is down (ip link set up %s, or sudo %s/setup_vcan.sh)" % (name, name, REPO_ROOT)
    if mtu < 72:
        return ("interface %s has MTU %d: CAN FD needs 72 (sudo ip link set %s down; sudo ip link set %s mtu 72; "
                "sudo ip link set %s up, or sudo %s/setup_vcan.sh)" % (name, mtu, name, name, name, REPO_ROOT))
    return None


def configurator_src():
    """The configurator's src/ directory, resolved as tests/configurator_env.sh does."""
    env = os.environ.get("SPSEC_CONFIGURATOR_SRC")
    if env:
        return env
    sub = os.path.join(REPO_ROOT, "canopens_configurator_python", "src")
    if os.path.isdir(os.path.join(sub, "spsec_configurator")):
        return sub
    return os.path.join(os.path.dirname(REPO_ROOT), "canopens_configurator_python", "src")


def participant_bin(args=None):
    explicit = getattr(args, "participant_bin", None) if args else None
    if explicit:
        return explicit
    return os.path.join(os.environ.get("SPSEC_BUILD_DIR") or os.path.join(REPO_ROOT, "build"), "spsec_participant")


def setup_commands(args, pids_to_provision=None, start=True, a_pid=FIRST_PID, b_pid=FIRST_PID + 1):
    """The exact commands that set the network up: start the participants, provision them."""
    binp = participant_bin(args)
    cfg_cli = os.path.join(os.path.dirname(configurator_src()), "spsec_cli.py")
    sec = args.secure_if
    lines = []
    if start:
        lines += ["# 1. start the participants; the Sync role is -t:",
                  "export SPSEC_STORAGE_PATH=$(mktemp -d /tmp/spsec_send_message.XXXXXX)/data",
                  "%s -t -s %s -i %s -p %d -l info > /tmp/p%d.log 2>&1 &" % (binp, sec, args.setup_sync_if, SYNC_PID,
                                                                          SYNC_PID),
                  "%s -s %s -i %s -p %d -l info > /tmp/p%d.log 2>&1 &" % (binp, sec, args.insecure_if, a_pid, a_pid)]
        if args.listen_if and args.listen_if != args.insecure_if:
            lines.append("%s -s %s -i %s -p %d -l info > /tmp/p%d.log 2>&1 &" % (binp, sec, args.listen_if, b_pid,
                                                                                 b_pid))
    pids = pids_to_provision or ([SYNC_PID, a_pid] + ([b_pid] if args.listen_if and args.listen_if != args.insecure_if
                                                      else []))
    lines += ["# %s provision them with the configurator (example keys, public test vectors):"
              % ("2." if start else "1."),
              "export SPSEC_CONFIGURATOR_SRC=%s" % configurator_src()]
    for p in pids:
        lines.append("python3 %s -i %s -p %d -k %s" % (cfg_cli, sec, p, args.keys))
    lines += ["# the followers reach SECURE about 5 s after their provisioning (time synchronisation); then repeat this "
              "command.",
              "# (the configurator's group_cli provision-discovered does the same for every participant it "
              "finds.)"]
    return lines


class NotSetUp(Exception):
    pass


def preflight(args, required_ifs):
    """Read-only checks. Returns the list of participants of the bus. Raises NotSetUp with the reasons."""
    problems, notes = [], []
    ifaces = []
    for name in [args.secure_if] + required_ifs:
        if name not in ifaces:
            ifaces.append(name)
    for name in ifaces:
        p = iface_problem(name)
        if p:
            problems.append(p)
    if problems:
        raise NotSetUp(problems, [], "interfaces")
    out("[preflight] interfaces up with MTU 72: %s" % " ".join(ifaces))

    parts = [p for p in find_participants()]
    bus = [p for p in parts if p.secure_if == args.secure_if]
    if args.wait_secure > 0:
        deadline = time.time() + args.wait_secure
        while time.time() < deadline and any(p.state not in SECURE_OK + SECURE_WARN for p in bus if p.log_path):
            time.sleep(0.5)
            for p in bus:
                p.refresh()
    chosen = []
    for want in required_ifs:
        mine = [p for p in bus if p.insecure_if == want]
        if not mine:
            other = [p for p in parts if p.insecure_if == want]
            if other:
                problems.append("the participant on insecure side %s uses secure side %s, not %s" % (
                    want, other[0].secure_if, args.secure_if))
            else:
                problems.append("no spsec_participant runs with -i %s -s %s" % (want, args.secure_if))
        else:
            chosen.extend(p for p in mine if p not in chosen)
    syncs = [p for p in bus if p.sync]
    if not syncs:
        problems.append("no Sync role (spsec_participant -t) runs on the secure side %s" % args.secure_if)
    for p in chosen + [s for s in syncs if s not in chosen]:
        line = "[preflight] " + p.describe()
        if p.state in SECURE_OK:
            out(line)
        elif p.state in SECURE_WARN:
            out(line + "  (Warning state: data is still bridged)")
        elif p.state is None:
            out(line)
            notes.append("p%d: the state is not readable (its output does not go to a file): the check relies on the "
                         "transfer itself; --probe asks it through the configurator" % p.pid)
        else:
            out(line)
            problems.append("p%d is %s, not Secure (not provisioned yet, or its time synchronisation is not done)" % (
                p.pid, p.state))
    for n in notes:
        out("[preflight] note: " + n)
    if problems:
        raise NotSetUp(problems, bus, "participants")
    return bus


def print_not_set_up(exc, args, a_pid=FIRST_PID, b_pid=FIRST_PID + 1):
    problems, bus, stage = exc.args
    err("send_message: the network is NOT set up:")
    for p in problems:
        err("  - " + p)
    err("")
    err("This script never provisions or changes keys. Set the network up, then run it again.")
    if stage == "interfaces":
        err("  sudo %s/setup_vcan.sh" % REPO_ROOT)
        return
    not_secure = [p.pid for p in bus if p.state not in SECURE_OK + SECURE_WARN and p.state is not None]
    if bus and not_secure and not any("no spsec_participant" in x or "no Sync role" in x for x in problems):
        cmds = setup_commands(args, pids_to_provision=sorted(not_secure), start=False)
        err("The participants run; provision the ones that are not Secure with the configurator:")
    else:
        used = {p.pid for p in bus}
        a, b = a_pid, b_pid
        while a in used or a == SYNC_PID:
            a += 1
        while b in used or b == a or b == SYNC_PID:
            b += 1
        cmds = setup_commands(args, start=True, a_pid=a, b_pid=b)
        err("Start the participants and provision them:")
    for c in cmds:
        err("  " + c)
    err("or let this script run exactly these commands: add --setup (needs %s and the configurator at %s)" % (
        participant_bin(args), configurator_src()))


def probe_participants(args, bus):
    """Opt-in active check: open a session with each participant and read D0h (code update capabilities) through the
    configurator library. A session puts a participant into Configuration for a moment: it needs about 5 s to be
    Secure again. Reads only; no register is written."""
    src = configurator_src()
    if not os.path.isdir(os.path.join(src, "spsec_configurator")):
        raise NotSetUp(["the configurator library is missing at %s (SPSEC_CONFIGURATOR_SRC)" % src], bus, "probe")
    if not os.path.isfile(args.keys):
        raise NotSetUp(["keys file %s not found" % args.keys], bus, "probe")
    sys.path.insert(0, src)
    try:
        from spsec_configurator.core.logging_util import configure_logging
        from spsec_configurator.core.configurator import (configurator_init, configurator_destroy,
                                                          configurator_start_session, configurator_terminate_session)
        from spsec_configurator.core.code_update import read_code_update_capabilities
        from spsec_configurator.cli.group_cli import _KEY_SELECTOR_BY_NAME
    except ImportError as e:
        raise NotSetUp(["the configurator library cannot be imported (%s): pip install -r %s/requirements.txt" % (
            e, os.path.dirname(src))], bus, "probe")
    configure_logging("ERROR")
    ok = True
    cfg = configurator_init(args.secure_if, args.keys)
    try:
        for p in bus:
            ret = configurator_start_session(cfg, p.pid, _KEY_SELECTOR_BY_NAME["integrator"], 5.0)
            if ret < 0:
                out("[probe] p%d: no session (%s): not provisioned with %s, or not answering" % (p.pid, ret, args.keys))
                ok = False
                continue
            try:
                caps = read_code_update_capabilities(cfg, p.pid)
            finally:
                configurator_terminate_session(cfg, p.pid)
            if caps is None:
                out("[probe] p%d: session ok, D0h not readable" % p.pid)
                ok = False
            else:
                out("[probe] p%d answers: D0h = 0x%08X (code update capable: %s)" % (
                    p.pid, caps.raw, "yes" if caps.update_capable else "no"))
    finally:
        configurator_destroy(cfg)
    return ok


def wait_secure(bus, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        for p in bus:
            p.refresh()
        if all((p.state in SECURE_OK + SECURE_WARN) for p in bus if p.log_path):
            return True
        time.sleep(0.5)
    return False


# ---------------------------------------------------------------------------------------------------------------------
# --setup: exactly the commands printed above (off by default)

def run_setup(args, a_pid, b_pid):
    binp = participant_bin(args)
    cfg_cli = os.path.join(os.path.dirname(configurator_src()), "spsec_cli.py")
    for what, path in (("participant binary", binp), ("configurator", cfg_cli), ("keys file", args.keys)):
        if not os.path.exists(path):
            err("send_message --setup: %s not found: %s" % (what, path))
            return EX_NOT_SETUP
    for name in (args.secure_if, args.insecure_if, args.setup_sync_if) + ((args.listen_if,) if args.listen_if else ()):
        p = iface_problem(name)
        if p:
            err("send_message --setup: " + p)
            return EX_NOT_SETUP
    running = find_participants()
    clash = [p for p in running if p.secure_if == args.secure_if]
    if clash:
        err("send_message --setup: participants already run on %s (%s): --setup starts a fresh network only; stop them "
            "or run without --setup" % (args.secure_if, ", ".join("p%d" % p.pid for p in clash)))
        return EX_NOT_SETUP
    import tempfile
    rundir = args.setup_dir or tempfile.mkdtemp(prefix="spsec_send_message.")
    os.makedirs(rundir, exist_ok=True)
    env = dict(os.environ, SPSEC_STORAGE_PATH=os.path.join(rundir, "data"))
    plan = [(SYNC_PID, args.setup_sync_if, True), (a_pid, args.insecure_if, False)]
    if args.listen_if and args.listen_if != args.insecure_if:
        plan.append((b_pid, args.listen_if, False))
    started = []
    out("[setup] run directory %s" % rundir)
    for pid, ifname, sync in plan:
        cmd = [binp] + (["-t"] if sync else []) + ["-s", args.secure_if, "-i", ifname, "-p", str(pid), "-l", "info"]
        log = open(os.path.join(rundir, "p%d.log" % pid), "wb")
        out("[setup] " + " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        started.append((pid, proc))
    for pid, proc in started:
        deadline = time.time() + 10
        logp = os.path.join(rundir, "p%d.log" % pid)
        while time.time() < deadline:
            with open(logp, "rb") as f:
                if b"Starting main loop" in f.read():
                    break
            time.sleep(0.1)
        else:
            err("send_message --setup: p%d did not start (see %s)" % (pid, logp))
            return EX_NOT_SETUP
    for pid, _proc in started:
        cmd = [sys.executable, cfg_cli, "-i", args.secure_if, "-p", str(pid), "-k", args.keys]
        out("[setup] " + " ".join(cmd))
        env2 = dict(os.environ, SPSEC_CONFIGURATOR_SRC=configurator_src())
        r = subprocess.run(cmd, stdout=open(os.path.join(rundir, "cfg%d.log" % pid), "wb"), stderr=subprocess.STDOUT,
                           env=env2)
        if r.returncode != 0:
            err("send_message --setup: the configurator failed for p%d (see %s/cfg%d.log)" % (pid, rundir, pid))
            return EX_NOT_SETUP
    out("[setup] participants left running: kill %s" % " ".join(str(p.pid) for _, p in started))
    time.sleep(1.0)
    args.wait_secure = max(args.wait_secure, 30)
    return None


# ---------------------------------------------------------------------------------------------------------------------
# the data path

class Tracker:
    """Matches frames that arrive on the peer's insecure side with the frames that were sent (FIFO per id+data)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.sent = []
        self.pending = collections.defaultdict(collections.deque)
        self.arrived = []
        self.other = 0
        self.all_arrived = threading.Event()

    def add_sent(self, entry):
        with self.lock:
            self.sent.append(entry)
            self.pending[(entry["id"], entry["data"])].append(entry)
            self.all_arrived.clear()

    def match(self, can_id, data, t_rx):
        with self.lock:
            q = self.pending.get((can_id, data))
            if q:
                entry = q.popleft()
                rec = {"seq": entry["seq"], "id": can_id, "data": data, "latency_ms": (t_rx - entry["t"]) * 1000.0,
                       "t": t_rx}
                self.arrived.append(rec)
                if len(self.arrived) >= len(self.sent):
                    self.all_arrived.set()
                return rec
            self.other += 1
            return None


def describe_internal(can_id, data):
    if (can_id >> 24) == 0x1A and len(data) == 5:
        return "internal event of p%d (state byte 0x%02X): register 0x%02X = 0x%08X" % (
            can_id & 0x7F, (can_id >> 16) & 0xFF, data[4], struct.unpack("<I", data[:4])[0])
    return None


def listener(ifname, tracker, stop, show_all, echo=False, echo_id=None, extended=False, label="recv", sock=None):
    # A socket does not receive its own frames, but every other socket of the interface does (also in this process):
    # to listen where one sends (echo, or --listen-if equal to --insecure-if) send and receive on the same socket.
    own = sock is None
    if own:
        sock = open_can(ifname)
    try:
        while not stop.is_set():
            fr = recv_frame(sock, 0.2)
            if not fr:
                continue
            can_id, data, is_ext, is_fd, ts = fr
            rec = tracker.match(can_id, data, ts) if tracker else None
            txt = printable(data)
            kind = "" if is_fd else " (classic CAN frame)"
            if rec:
                out("[%s] %s #%d id=%s len=%d data=%s%s latency=%.2f ms%s" % (
                    now(), label, rec["seq"], fmt_frame_id(can_id), len(data), data.hex().upper() or "-",
                    (' text="%s"' % txt) if txt else "", rec["latency_ms"], kind))
            elif show_all or echo:
                note = describe_internal(can_id, data)
                out("[%s] %s id=%s len=%d data=%s%s%s" % (
                    now(), "other" if not echo else "got ", fmt_frame_id(can_id), len(data),
                    data.hex().upper() or "-", (" (" + note + ")") if note else "", kind))
            if echo and is_fd:
                if check_id(can_id, extended) is None and (can_id <= MAX_STD_ID or extended):
                    eid = can_id if echo_id is None else echo_id
                    send_frame(sock, eid, data)
                    out("[%s] echo id=%s len=%d data=%s" % (now(), fmt_frame_id(eid), len(data),
                                                         data.hex().upper() or "-"))
    finally:
        if own:
            sock.close()


class WireTap(threading.Thread):
    """Shows the frames of the sent identifiers on the secure bus: ciphertext + padding, 2 byte stamp, 8 byte tag."""

    def __init__(self, ifname):
        super().__init__(daemon=True)
        self.ifname = ifname
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.expect = collections.defaultdict(collections.deque)
        self.ids = set()
        self.frames = 0
        self.plain_visible = 0
        self.sock = open_can(ifname)

    def add(self, can_id, data):
        with self.lock:
            self.ids.add(can_id)
            self.expect[can_id].append(data)

    def run(self):
        try:
            while not self.stop_ev.is_set():
                fr = recv_frame(self.sock, 0.2)
                if not fr:
                    continue
                can_id, data, _ext, _fd, _ts = fr
                with self.lock:
                    if can_id not in self.ids:
                        continue
                    plain = self.expect[can_id].popleft() if self.expect[can_id] else None
                if len(data) < 10:
                    continue
                body, stamp, tag = data[:-10], data[-10:-8], data[-8:]
                n = len(plain) if plain is not None else None
                verdict = ""
                if plain is not None and n:
                    if body[:n] == plain:
                        verdict = ("  PLAINTEXT VISIBLE on the secure bus (authentication-only mode?)" if n >= 2 else
                                   "  (1 byte payload equals its ciphertext byte, chance 1/256)")
                        if n >= 2:
                            self.plain_visible += 1
                    else:
                        verdict = "  ciphertext differs from the plaintext %s" % plain.hex().upper()
                elif plain is not None:
                    verdict = "  (empty payload)"
                else:
                    verdict = "  (frame of another sender)"
                self.frames += 1
                ct = body[:n] if n is not None else body
                pad = body[n:] if n is not None else b""
                out("[%s] wire %s id=%s len=%d ciphertext=%s%s stamp=%s tag=%s%s" % (
                    now(), self.ifname, fmt_frame_id(can_id), len(data), ct.hex().upper() or "-",
                    (" padding=" + pad.hex().upper()) if pad else "", stamp.hex().upper(), tag.hex().upper(), verdict))
        finally:
            self.sock.close()


def sender_loop(args, sock, tracker, tap, items, rate, state):
    interval = 1.0 / rate if rate and rate > 0 else 0.0
    nxt = time.time()
    for can_id, data in items:
        if interval:
            delay = nxt - time.time()
            if delay > 0:
                time.sleep(delay)
            nxt += interval
        state["seq"] += 1
        entry = {"seq": state["seq"], "id": can_id, "data": data, "t": 0.0}
        if tap:
            tap.add(can_id, data)
        entry["t"] = time.time()
        tracker.add_sent(entry)
        try:
            send_frame(sock, can_id, data)
        except OSError as e:
            err("send_message: cannot send on %s: %s" % (args.insecure_if, e))
            return False
        txt = printable(data)
        out("[%s] sent #%d id=%s len=%d data=%s%s" % (now(), entry["seq"], fmt_frame_id(can_id), len(data),
                                                    data.hex().upper() or "-", (' text="%s"' % txt) if txt else ""))
    return True


def parse_interactive_line(line, last_id):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split(None, 1)
    try:
        can_id = int(parts[0], 0)
        rest = parts[1] if len(parts) > 1 else ""
    except ValueError:
        can_id = last_id
        rest = line
    rest = rest.strip()
    if rest.lower().startswith("text:"):
        data = rest[5:].encode("utf-8")
    elif len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in "\"'":
        data = rest[1:-1].encode("utf-8")
    else:
        data = parse_hex(rest)
    return can_id, data


def summarize(args, tracker, tap):
    sent, got = len(tracker.sent), len(tracker.arrived)
    lines = ["", "summary: sent %d frame(s) into %s" % (sent, args.insecure_if)]
    if args.listen_if:
        lat = [r["latency_ms"] for r in tracker.arrived]
        lines.append("         arrived %d of %d on %s (%d other frame(s) seen there)" % (got, sent, args.listen_if,
                                                                                          tracker.other))
        if lat:
            lines.append("         latency ms: min %.2f  avg %.2f  max %.2f" % (min(lat), sum(lat) / len(lat), max(lat)))
    if tap:
        lines.append("         secure bus %s: %d frame(s) shown, plaintext visible in %d" % (
            args.secure_if, tap.frames, tap.plain_visible))
    out("\n".join(lines))


# ---------------------------------------------------------------------------------------------------------------------

def build_parser():
    ap = argparse.ArgumentParser(
        prog="send_message.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  send_message.py --id 0x123 --data DEADBEEF --listen-if vcan2 --listen 3\n"
            "  send_message.py --id 0x181 --text hello --count 10 --rate 5 --listen-if vcan2 --secure-if vcan0 --show-wire\n"
            "  send_message.py --interactive --listen-if vcan2           (lines: 'ID HEX', 'ID text:hello', or just 'HEX')\n"
            "  send_message.py --echo --listen-if vcan2                  (on the peer: sends every frame back)\n"
            "  send_message.py --id 0x123 --data 01 --listen-if vcan1 --listen 3   (with an echo running on the peer)\n"))
    ap.add_argument("--insecure-if", "-i", default="vcan1", metavar="IF",
                    help="insecure side of participant A: the plain frames go in here (its -i, default vcan1)")
    ap.add_argument("--secure-if", "-s", default="vcan0", metavar="IF",
                    help="the secure bus (the participants' -s, default vcan0)")
    ap.add_argument("--id", type=parse_int, default=0x123, metavar="ID",
                    help="CAN identifier, 11-bit unless --extended (default 0x123)")
    ap.add_argument("--data", metavar="HEX", help="payload as hex, e.g. DEADBEEF (0..48 bytes)")
    ap.add_argument("--text", metavar="STRING", help="payload as text (UTF-8, 0..48 bytes), instead of --data")
    ap.add_argument("--count", "-n", type=int, default=1, metavar="N", help="send the frame N times (default 1)")
    ap.add_argument("--rate", type=float, default=20.0, metavar="HZ",
                    help="frames per second (default 20; 0 = as fast as possible)")
    ap.add_argument("--listen-if", metavar="IF",
                    help="insecure side of the peer participant B: what arrives there is printed with its latency "
                         "(default: none; with --echo: the interface to echo on)")
    ap.add_argument("--listen", type=float, metavar="SECS",
                    help="how long to wait for the last frame (default 2; with --echo how long to run, default until "
                         "Ctrl-C)")
    ap.add_argument("--show-wire", action="store_true",
                    help="also print the frames of the sent identifiers on the secure bus (--secure-if): the "
                         "ciphertext, to show it is not the plaintext")
    ap.add_argument("--all", action="store_true",
                    help="also print the other frames seen on --listen-if (e.g. internal events of the participant)")
    ap.add_argument("--echo", action="store_true",
                    help="peer mode: receive on --listen-if and send every data frame back into the same interface "
                         "(the participant there protects it and A outputs it on its insecure side)")
    ap.add_argument("--echo-id", type=parse_int, metavar="ID", help="send the echoes with this identifier "
                                                                      "(default: the received one)")
    ap.add_argument("--interactive", action="store_true",
                    help="read 'ID HEX' (or 'ID text:STRING', or only 'HEX' for the last ID) lines from stdin; "
                         "'quit' or end of input stops")
    ap.add_argument("--extended", action="store_true", help="allow 29-bit identifiers above 0x7FF")
    ap.add_argument("--out", metavar="FILE", help="write '<id hex> <data hex> <latency ms>' per arrived frame")
    ap.add_argument("--no-preflight", action="store_true",
                    help="skip the preflight (for a network that is not made of Linux participants on this machine)")
    ap.add_argument("--wait-secure", type=float, default=0.0, metavar="SECS",
                    help="wait up to SECS for the participants to be Secure before giving up (default 0)")
    ap.add_argument("--probe", action="store_true",
                    help="also ask each participant through the configurator library (session with the integrator key "
                         "of --keys, read D0h). Needs SPSEC_CONFIGURATOR_SRC; a session leaves Secure for ~5 s")
    ap.add_argument("--keys", default=os.path.join(HERE, "example_keys.txt"), metavar="FILE",
                    help="keys file of --probe and --setup (default tests/example_keys.txt, public test vectors)")
    ap.add_argument("--setup", action="store_true",
                    help="start the participants and provision them with the configurator (exactly the commands the "
                         "not-set-up message prints); off by default, needs a build and a free network")
    ap.add_argument("--participant-bin", metavar="PATH", help="spsec_participant for --setup (default "
                    "$SPSEC_BUILD_DIR/spsec_participant or build/spsec_participant)")
    ap.add_argument("--setup-sync-if", default="vcan3", metavar="IF",
                    help="insecure side of the Sync role started by --setup (default vcan3)")
    ap.add_argument("--setup-dir", metavar="DIR", help="run directory of --setup (logs, storage; default a new "
                                                         "directory under the temporary directory)")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.id is None:
        args.id = 0x123

    # ---- argument validation (before anything touches the bus)
    def usage(msg):
        err("send_message: " + msg)
        return EX_USAGE

    if args.count < 1:
        return usage("--count must be at least 1")
    if args.data is not None and args.text is not None:
        return usage("give --data or --text, not both")
    payload = None
    try:
        if args.data is not None:
            payload = parse_hex(args.data)
        elif args.text is not None:
            payload = args.text.encode("utf-8")
    except ValueError as e:
        return usage("--data: %s" % e)
    if payload is not None:
        msg = check_payload(payload)
        if msg:
            return usage(msg)
    msg = check_id(args.id, args.extended)
    if msg and not args.echo:
        return usage(msg)
    if args.echo_id is not None:
        msg = check_id(args.echo_id, args.extended)
        if msg:
            return usage("--echo-id: " + msg)
    if args.echo:
        if not args.listen_if:
            return usage("--echo needs --listen-if (the insecure interface of the participant that echoes)")
        if args.interactive or payload is not None:
            return usage("--echo only echoes: no --data/--text/--interactive")
    elif payload is None and not args.interactive:
        return usage("nothing to send: give --data HEX or --text STRING (or --interactive)")
    if args.show_wire and args.secure_if == args.insecure_if:
        return usage("--secure-if and --insecure-if are the same interface")
    listen_secs = args.listen if args.listen is not None else (None if args.echo else 2.0)

    required = [args.listen_if] if args.echo else [args.insecure_if] + (
        [args.listen_if] if args.listen_if and args.listen_if != args.insecure_if else [])
    a_pid, b_pid = FIRST_PID, FIRST_PID + 1

    # ---- optional setup, then the read-only preflight
    if args.setup:
        rc = run_setup(args, a_pid, b_pid)
        if rc is not None:
            return rc
    bus = []
    if not args.no_preflight:
        try:
            bus = preflight(args, required)
            if args.probe:
                if not probe_participants(args, bus):
                    raise NotSetUp(["a participant did not answer the configurator probe"], bus, "probe")
                out("[probe] waiting for the participants to be Secure again")
                if not wait_secure(bus, 20.0):
                    raise NotSetUp(["the participants are not Secure again after the probe"], bus, "probe")
        except NotSetUp as e:
            print_not_set_up(e, args)
            return EX_NOT_SETUP
    else:
        err("send_message: --no-preflight: the network is not checked")
        for name in [args.secure_if] + required:
            p = iface_problem(name)
            if p:
                err("send_message: " + p)
                return EX_NOT_SETUP

    stop = threading.Event()
    threads = []
    tracker = Tracker()

    # ---- echo mode
    if args.echo:
        t = threading.Thread(target=listener, args=(args.listen_if, None, stop, True, True, args.echo_id,
                                                    args.extended), daemon=True)
        t.start()
        out("[echo] echoing every data frame of %s back into %s (Ctrl-C stops)" % (args.listen_if, args.listen_if))
        try:
            if listen_secs is None:
                while True:
                    time.sleep(1)
            else:
                time.sleep(listen_secs)
        except KeyboardInterrupt:
            pass
        stop.set()
        t.join(1.0)
        return EX_OK

    # ---- sender
    tap = None
    if args.show_wire:
        tap = WireTap(args.secure_if)
        tap.start()
    same_if = args.listen_if == args.insecure_if
    sock = open_can(args.insecure_if, receive=same_if)
    if args.listen_if:
        t = threading.Thread(target=listener, args=(args.listen_if, tracker, stop, args.all, False, None, False,
                                                    "recv", sock if same_if else None), daemon=True)
        t.start()
        threads.append(t)
    time.sleep(0.2)             # let the receivers attach
    state = {"seq": 0}
    out("[%s] path: %s (plain, A insecure) -> SPsec -> %s -> %s (plain, peer insecure)" % (
        now(), args.insecure_if, args.secure_if, args.listen_if or "(not listened to)"))
    ok = True
    try:
        if args.interactive:
            out("interactive: 'ID HEX' | 'ID text:STRING' | 'HEX' (last ID %s) | quit" % fmt_frame_id(args.id))
            last_id = args.id
            for line in sys.stdin:
                if line.strip().lower() in ("quit", "exit", "q"):
                    break
                try:
                    item = parse_interactive_line(line, last_id)
                except ValueError as e:
                    err("  ? %s" % e)
                    continue
                if item is None:
                    continue
                msg = check_id(item[0], args.extended) or check_payload(item[1])
                if msg:
                    err("  ? " + msg)
                    continue
                last_id = item[0]
                ok = sender_loop(args, sock, tracker, tap, [item], 0, state) and ok
        else:
            items = [(args.id, payload)] * args.count
            ok = sender_loop(args, sock, tracker, tap, items, args.rate, state)
        if args.listen_if and tracker.sent:
            tracker.all_arrived.wait(listen_secs) if len(tracker.arrived) < len(tracker.sent) else None
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if tap:
            time.sleep(0.2)
            tap.stop_ev.set()
        for t in threads:
            t.join(1.0)
        sock.close()
    summarize(args, tracker, tap)
    if args.out:
        with open(args.out, "w") as f:
            for r in tracker.arrived:
                f.write("%x %s %.3f\n" % (r["id"], r["data"].hex(), r["latency_ms"]))
    if not ok:
        return EX_NOT_ARRIVED
    if args.listen_if and len(tracker.arrived) < len(tracker.sent):
        err("send_message: %d of %d frame(s) did NOT arrive on %s (is the peer on that interface Secure? try --probe, "
            "or the participant logs)" % (len(tracker.sent) - len(tracker.arrived), len(tracker.sent), args.listen_if))
        return EX_NOT_ARRIVED
    if tap and tap.plain_visible:
        return EX_NOT_ARRIVED
    return EX_OK


if __name__ == "__main__":
    sys.exit(main())
