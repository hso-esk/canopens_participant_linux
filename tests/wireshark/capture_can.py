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
"""Capture SocketCAN interfaces to pcap files (one file per interface).

Standard library only and unprivileged: a CAN_RAW socket needs no
CAP_NET_RAW, unlike dumpcap. Classic and CAN FD frames; error and RTR frames
are skipped. Stops on SIGINT/SIGTERM or after --duration seconds.

  capture_can.py --out DIR vcan0 vcan1 [--duration 30]
"""

import argparse
import os
import select
import signal
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spsec_pcap import can_record, pcap_header  # noqa: E402

CAN_EFF_FLAG = 0x80000000
CAN_RTR_FLAG = 0x40000000
CAN_ERR_FLAG = 0x20000000
CAN_MTU, CANFD_MTU = 16, 72

stop = False


def _stop(_sig, _frm):
    global stop
    stop = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ifaces", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--duration", type=float, default=0.0)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    socks, files, counts = {}, {}, {}
    for ifc in args.ifaces:
        s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        s.setsockopt(socket.SOL_CAN_RAW, socket.CAN_RAW_FD_FRAMES, 1)
        s.bind((ifc,))
        s.setblocking(False)
        socks[s.fileno()] = (s, ifc)
        fh = open(os.path.join(args.out, f"{ifc}.pcap"), "wb")
        fh.write(pcap_header())
        files[ifc] = fh
        counts[ifc] = 0
    print(f"capturing {' '.join(args.ifaces)} -> {args.out}", flush=True)
    t_end = time.time() + args.duration if args.duration > 0 else None
    while not stop and (t_end is None or time.time() < t_end):
        ready, _, _ = select.select([v[0] for v in socks.values()], [], [], 0.2)
        for s in ready:
            _, ifc = socks[s.fileno()]
            try:
                buf = s.recv(CANFD_MTU)
            except BlockingIOError:
                continue
            ts = time.time()
            if len(buf) not in (CAN_MTU, CANFD_MTU):
                continue
            raw_id, length = struct.unpack_from("=IB", buf, 0)
            if raw_id & (CAN_ERR_FLAG | CAN_RTR_FLAG):
                continue
            ext = bool(raw_id & CAN_EFF_FLAG)
            fd = len(buf) == CANFD_MTU
            files[ifc].write(can_record(raw_id & 0x1FFFFFFF, bytes(buf[8:8 + length]), ext, fd, ts))
            counts[ifc] += 1
    for ifc, fh in files.items():
        fh.close()
    print("captured " + ", ".join(f"{k}={v}" for k, v in counts.items()), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
