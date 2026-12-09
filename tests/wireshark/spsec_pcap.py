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
"""Minimal pcap writer for SocketCAN frames (LINKTYPE_CAN_SOCKETCAN, 227).

Standard library only. The pseudo header is the Linux struct canfd_frame:
CAN ID big endian with the EFF flag (bit 31), length, flags (CANFD_FDF 0x04
for CAN FD), two reserved bytes, data.
"""

import struct

LINKTYPE_CAN_SOCKETCAN = 227
CAN_EFF_FLAG = 0x80000000
CANFD_FDF = 0x04


def pcap_header() -> bytes:
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_CAN_SOCKETCAN)


def can_record(can_id: int, data: bytes, ext: bool, fd: bool, ts: float = 0.0) -> bytes:
    if fd:
        if len(data) > 64:
            raise ValueError("CAN FD data longer than 64 bytes")
        body = data + bytes(64 - len(data))
        flags = CANFD_FDF
    else:
        if len(data) > 8:
            raise ValueError("classic CAN data longer than 8 bytes")
        body = data + bytes(8 - len(data))
        flags = 0
    raw_id = (can_id & (0x1FFFFFFF if ext else 0x7FF)) | (CAN_EFF_FLAG if ext else 0)
    pkt = struct.pack(">IBBBB", raw_id, len(data), flags, 0, 0) + body
    sec = int(ts)
    usec = int(round((ts - sec) * 1e6))
    return struct.pack("<IIII", sec, usec, len(pkt), len(pkt)) + pkt


def write_pcap(path: str, frames) -> None:
    """frames: iterable of (can_id, data, ext, fd) or (can_id, data, ext, fd, ts)."""
    with open(path, "wb") as fh:
        fh.write(pcap_header())
        for i, fr in enumerate(frames):
            ts = fr[4] if len(fr) > 4 else float(i) * 0.001
            fh.write(can_record(fr[0], fr[1], fr[2], fr[3], ts))
