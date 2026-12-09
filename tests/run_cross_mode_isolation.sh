#!/usr/bin/env python3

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

"""Cross-Mode Protocol Isolation Test: verifies AEAD and auth-only isolation."""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time


def main():
    p = argparse.ArgumentParser(description="Cross-Mode Isolation Test")
    p.add_argument("--repo-root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    p.add_argument("--build-dir", default=None)
    p.add_argument("--duration", type=int, default=15, help="How long to run (s)")
    args = p.parse_args()

    build_dir = args.build_dir or os.path.join(args.repo_root, "build")
    participant_bin = os.path.join(build_dir, "spsec_participant")
    keys_file = os.path.join(args.repo_root, "tests", "example_keys.txt")

    if not os.path.isfile(participant_bin):
        print(f"ERROR: {participant_bin} not built", file=sys.stderr)
        return 1
    if not os.path.isfile(keys_file):
        print(f"ERROR: {keys_file} not found", file=sys.stderr)
        return 1

    print(f"[cross-mode] Build: {build_dir}")
    print("[cross-mode] Starting AEAD participant (PID 120, TSA) and auth-only participant (PID 121)")

    # Both participants share the secure bus (vcan0, -s), each has its own insecure side;
    # A is the time-sync authority so both reach SECURE; storage is private to this run.
    rundir = tempfile.mkdtemp(prefix="cross_mode_")
    env = dict(os.environ, SPSEC_STORAGE_PATH=os.path.join(rundir, "storage"))
    os.makedirs(env["SPSEC_STORAGE_PATH"], exist_ok=True)
    log_a = os.path.join(rundir, "aead.log")
    log_b = os.path.join(rundir, "auth_only.log")

    procs = []
    with open(log_a, "w") as fa, open(log_b, "w") as fb:
        p_a = subprocess.Popen(
            [participant_bin, "-s", "vcan0", "-i", "vcan1", "-p", "120", "-k", keys_file,
             "-t", "-l", "info"],
            stdout=fa, stderr=subprocess.STDOUT, env=env,
        )
        procs.append(p_a)
        p_b = subprocess.Popen(
            [participant_bin, "-s", "vcan0", "-i", "vcan2", "-p", "121", "-k", keys_file,
             "-A", "-l", "info"],
            stdout=fb, stderr=subprocess.STDOUT, env=env,
        )
        procs.append(p_b)

        died = []
        try:
            time.sleep(args.duration)
            # A participant that already exited (crash or startup error) fails the test.
            died = [(n, q.returncode) for n, q in (("AEAD", p_a), ("AUTH-ONLY", p_b))
                    if q.poll() is not None]
        finally:
            for q in procs:
                if q.poll() is None:
                    q.terminate()
            for q in procs:
                try:
                    q.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    q.kill()
                    q.wait(timeout=2)

    texts = {}
    for label, log in [("AEAD", log_a), ("AUTH-ONLY", log_b)]:
        with open(log, errors="replace") as f:
            texts[label] = f.read()
        print(f"\n[cross-mode] === {label} log tail ===")
        for line in texts[label].splitlines()[-20:]:
            print(f"  {line}")

    failures = []
    for name, rc in died:
        failures.append(f"{name} participant exited early (rc={rc})")
    for label, text in texts.items():
        # Each node must have started and been in a normal run before the mismatch.
        if "State transition: Waiting -> Secure" not in text:
            failures.append(f"{label} never reached SECURE (setup problem, isolation not exercised)")
        # The other mode's secure frames must be rejected, never silently accepted.
        if "Failed to process secure message" not in text and \
           "Security event detected" not in text:
            failures.append(f"{label} did not reject the other mode's secure frames")

    if failures:
        for msg in failures:
            print(f"[cross-mode] FAIL: {msg}", file=sys.stderr)
        print(f"[cross-mode] logs kept in {rundir}", file=sys.stderr)
        return 1

    shutil.rmtree(rundir, ignore_errors=True)
    print("[cross-mode] PASS: both nodes rejected the other mode's secure frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
