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
"""Field-level test of wireshark/spsec.lua against SPsec302 v1.42 frames.

Every frame of every run is checked against an expectation table: protocol
column, spsec.* fields, no undissected data.data on claimed frames, no
_ws.malformed / _ws.lua.error, and expert errors on exactly the frames that
are meant to carry one. Frames: one of every message type with the sizes of
SPsec302 v1.42 and of the participant, padded segments, data plane frames
with the opt-in ID range preference, negative cases (J1939, out-of-range,
too long, unknown control plane), the known-answer frames of
test_vectors/spsec302_kat.json and, when present, the recorded e2e capture
in tests/wireshark/fixtures/.

Standard library only. Usage:
  spsec_dissector_test.py --dissector wireshark/spsec.lua [--keep] [--workdir DIR]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spsec_pcap import write_pcap  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
KAT_JSON = os.path.join(REPO, "test_vectors", "spsec302_kat.json")
FIXTURES = os.path.join(HERE, "fixtures")

SEV_ERROR = 0x800000

FIELDS = [
    "frame.number", "_ws.col.protocol", "_ws.col.info",
    "spsec.msg_type", "spsec.plane", "spsec.priority", "spsec.cpmt", "spsec.addressing",
    "spsec.pid", "spsec.role", "spsec.counter", "spsec.ext_priority",
    "spsec.key_selector", "spsec.reserved", "spsec.random", "spsec.auth_tag",
    "spsec.ciphertext", "spsec.payload", "spsec.data_len", "spsec.padding_count",
    "spsec.padding_bytes", "spsec.sec_stamp", "spsec.timestamp_lsbs", "spsec.timestamp",
    "spsec.time_correction", "spsec.csalt", "spsec.hb_state", "spsec.event_state",
    "spsec.state", "spsec.alert", "spsec.event_reg", "spsec.event_data", "spsec.event_code",
    "spsec.session_key_selector", "spsec.session_hello_frame",
    "data.data", "_ws.malformed", "_ws.lua.error", "_ws.expert.severity", "_ws.expert.message",
]

# --- CAN IDs (SPsec302 v1.42 §6 Figure 4) ------------------------------------


def cp_id(prio, svc, mt, sd, pid):
    return (prio << 26) | (1 << 25) | (svc << 16) | (mt << 8) | (sd << 7) | (pid & 0x7F)


def sess(mt, sd, svc, pid):
    return cp_id(7, svc, mt, sd, pid)


def auth_req_id(pid):
    return cp_id(2, 0xFF, 8, 0, pid)


def auth_resp_id(pid):
    return cp_id(1, 0x23, 8, 1, pid)


SYNC_ID = cp_id(0, 0x21, 9, 0, 0)


def hb_id(st, pid):
    return cp_id(4, st, 10, 0, pid)


def evt_id(st, pid):
    return cp_id(6, st, 12, 0, pid)


# --- Payload helpers ---------------------------------------------------------

VALID_FD = [12, 16, 20, 24, 32, 48, 64]


def next_valid(n):
    if n <= 8:
        return n
    return next(v for v in VALID_FD if n >= 0 and n <= v)


def seq(start, n):
    return bytes((start + i) & 0xFF for i in range(n))


TAG = bytes(range(0xA0, 0xA8))      # last byte A7h, not FFh


def stamp(ts, pad, tag=TAG):
    w = (pad << 12) | (ts & 0x0FFF)
    return w.to_bytes(2, "little") + tag


def dp_frame(data, ts, tag=TAG):
    """Data plane frame as the participant builds it (session_appdata.c)."""
    pad = next_valid(len(data) + 10) - len(data) - 10
    return data + b"\xff" * pad + stamp(ts, pad, tag)


def segment(data, tag=TAG):
    """Read/Write Segment as the participant builds it (participant_channel_can.c)."""
    raw = data + tag
    return raw + b"\xff" * (next_valid(len(raw)) - len(raw))


# --- Expectation table: (can_id, data, ext, fd, expect); expect keys are tshark fields (int numeric, bytes hex, str
# exact, None empty) --- plus "claimed", "errors", "expert_has", "info_has".


def C(can_id, data, expect, ext=True, fd=True):
    return (can_id, data, ext, fd, expect)


def main_cases(kat):
    P = 120
    cases = []
    # Session (§6.1-§6.4), pid 120, counter running from 01h
    cli_rnd, srv_rnd = seq(0x10, 16), seq(0x30, 16)
    cases.append(C(sess(0, 1, 0xFF, P), bytes([15, 0xFF, 0xFF, 0xFF]) + cli_rnd, {
        "spsec.msg_type": "Client Hello Request", "spsec.pid": P, "spsec.cpmt": 0,
        "spsec.addressing": 1, "spsec.role": 1, "spsec.key_selector": 15,
        "spsec.reserved": b"\xff\xff\xff", "spsec.random": cli_rnd, "spsec.counter": None,
        "info_has": "ks Provisioning Key"}))
    cases.append(C(sess(0, 0, 0xFF, P), srv_rnd, {
        "spsec.msg_type": "Server Hello Response", "spsec.addressing": 0, "spsec.role": 2,
        "spsec.random": srv_rnd, "spsec.session_key_selector": 15}))
    cases.append(C(sess(1, 1, 0x01, P), TAG, {
        "spsec.msg_type": "Client Finished Request", "spsec.counter": 0x01, "spsec.auth_tag": TAG}))
    cases.append(C(sess(1, 0, 0x02, P), TAG, {
        "spsec.msg_type": "Server Finished Response", "spsec.counter": 0x02, "spsec.addressing": 0}))
    cases.append(C(sess(2, 1, 0x03, P), seq(0x40, 8) + TAG, {
        "spsec.msg_type": "Client Read Initiate Request", "spsec.ciphertext": seq(0x40, 8),
        "spsec.auth_tag": TAG}))
    cases.append(C(sess(2, 0, 0x04, P), seq(0x48, 8) + TAG, {
        "spsec.msg_type": "Server Read Initiate Response", "spsec.ciphertext": seq(0x48, 8)}))
    cases.append(C(sess(3, 1, 0x05, P), TAG, {
        "spsec.msg_type": "Client Read Segment Request", "spsec.auth_tag": TAG}))
    # 1-byte register: 9 bytes padded to 12 (3 x FFh behind the tag)
    cases.append(C(sess(3, 0, 0x06, P), segment(b"\x5a"), {
        "spsec.msg_type": "Server Read Segment Response", "spsec.ciphertext": b"\x5a",
        "spsec.data_len": 1, "spsec.auth_tag": TAG, "spsec.padding_count": 3,
        "spsec.padding_bytes": b"\xff" * 3, "expert_has": ["Padding inferred"]}))
    cases.append(C(sess(4, 1, 0x07, P), seq(0x50, 8) + TAG, {
        "spsec.msg_type": "Client Write Initiate Request"}))
    cases.append(C(sess(4, 0, 0x08, P), seq(0x58, 8) + TAG, {
        "spsec.msg_type": "Server Write Initiate Response"}))
    # 32-byte key: 40 bytes padded to 48
    cases.append(C(sess(5, 1, 0x09, P), segment(seq(0x60, 32)), {
        "spsec.msg_type": "Client Write Segment Request", "spsec.ciphertext": seq(0x60, 32),
        "spsec.data_len": 32, "spsec.auth_tag": TAG, "spsec.padding_count": 8}))
    cases.append(C(sess(5, 0, 0x0A, P), seq(0x80, 4) + TAG, {
        "spsec.msg_type": "Server Write Segment Response", "spsec.ciphertext": seq(0x80, 4),
        "spsec.auth_tag": TAG}))
    # 56 data bytes: 64 bytes, no padding
    cases.append(C(sess(3, 0, 0x0B, P), segment(seq(0x00, 56)), {
        "spsec.msg_type": "Server Read Segment Response", "spsec.data_len": 56,
        "spsec.padding_count": 0, "spsec.padding_bytes": None, "spsec.auth_tag": TAG}))
    # final segment of 45 bytes: 53 bytes padded to 64 (11 x FFh)
    cases.append(C(sess(3, 0, 0x0C, P), segment(seq(0x00, 45)), {
        "spsec.msg_type": "Server Read Segment Response", "spsec.data_len": 45,
        "spsec.padding_count": 11, "spsec.auth_tag": TAG}))
    # tag ending in FFh: 16 + 8 = 24 bytes, no padding; the dissector takes the
    # last FFh for padding (documented limit, flagged by the note)
    tag_ff = bytes(range(0xB0, 0xB7)) + b"\xff"
    cases.append(C(sess(5, 1, 0x0D, P), segment(seq(0x20, 16), tag_ff), {
        "spsec.msg_type": "Client Write Segment Request", "spsec.data_len": 15,
        "spsec.padding_count": 1, "spsec.auth_tag": seq(0x2F, 1) + tag_ff[:7],
        "expert_has": ["misplaced if the tag ends in FFh"]}))
    cases.append(C(sess(6, 1, 0x0E, P), TAG, {"spsec.msg_type": "Client Terminate Request"}))
    cases.append(C(sess(6, 0, 0x0F, P), TAG, {"spsec.msg_type": "Server Terminate Response"}))

    # Parameter authentication (§6.5), pid 121: request source, response destination
    cases.append(C(auth_req_id(121), seq(0x90, 16), {
        "spsec.msg_type": "Client Parameter Authentication Request", "spsec.pid": 121,
        "spsec.addressing": 0, "spsec.role": 1, "spsec.random": seq(0x90, 16)}))
    tim = (0x0000123456789ABC).to_bytes(8, "little")
    cases.append(C(auth_resp_id(121), tim + seq(0xC0, 8) + TAG, {
        "spsec.msg_type": "Server Parameter Authentication Response", "spsec.addressing": 1,
        "spsec.role": 2, "spsec.ext_priority": 0x23, "spsec.timestamp": 0x123456789ABC,
        "spsec.csalt": seq(0xC0, 8), "spsec.auth_tag": TAG}))

    # Sync Time (§6.6.1) and Heartbeat (§6.7.1): encrypted payload by default
    cases.append(C(SYNC_ID, dp_frame(seq(0xD0, 10), 0x456), {
        "spsec.msg_type": "Sync Time Broadcast", "spsec.pid": 0, "spsec.role": 3,
        "spsec.ext_priority": 0x21, "spsec.ciphertext": seq(0xD0, 10), "spsec.payload": None,
        "spsec.data_len": 10, "spsec.timestamp_lsbs": 0x456, "spsec.padding_count": 0,
        "spsec.auth_tag": TAG, "spsec.timestamp": None}))
    cases.append(C(hb_id(0x02, 121), dp_frame(b"\x3c\x91", 0x0AB), {
        "spsec.msg_type": "Secure Heartbeat Broadcast", "spsec.pid": 121, "spsec.hb_state": 0x02,
        "spsec.state": 2, "spsec.alert": 0, "spsec.ciphertext": b"\x3c\x91", "spsec.data_len": 2,
        "spsec.timestamp_lsbs": 0x0AB, "info_has": "st Secure"}))
    cases.append(C(hb_id(0x83, 122), dp_frame(b"\x00\x01", 0xFFF), {
        "spsec.msg_type": "Secure Heartbeat Broadcast", "spsec.hb_state": 0x83, "spsec.state": 3,
        "spsec.alert": 1, "spsec.timestamp_lsbs": 0xFFF, "info_has": "st Warning (alert)"}))

    # Internal SPsec Event (§7.1): dat LE32 | reg, 5 bytes
    cases.append(C(evt_id(0x02, P), (2).to_bytes(4, "little") + b"\x50", {
        "spsec.msg_type": "Internal SPsec Event", "spsec.role": 4, "spsec.event_reg": 0x50,
        "spsec.event_data": 2, "spsec.event_state": [0x02, 0x02], "spsec.state": [2, 2],
        "info_has": "50h SPsec Status = 0x00000002 (Secure)"}))
    cases.append(C(evt_id(0x03, P), (0xEE00).to_bytes(4, "little") + b"\x51", {
        "spsec.msg_type": "Internal SPsec Event", "spsec.event_reg": 0x51,
        "spsec.event_code": 0xEE00, "info_has": "SDP_AUTH_FAILURE"}))
    cases.append(C(evt_id(0x01, P), (P).to_bytes(4, "little") + b"\x60", {
        "spsec.event_reg": 0x60, "spsec.event_data": P, "info_has": "60h Participant ID"}))
    cases.append(C(evt_id(0x01, P), (0xEF79).to_bytes(4, "little") + b"\x51", {
        "spsec.event_code": 0xEF79, "info_has": "SDP_HB_LOSS (Participant 121)"}, fd=False))

    # Data plane (§2.9) with the opt-in ranges 0x180-0x1FF / 0x18FF5000-0x18FF50FF
    df = kat["data_frame"]
    kat_df = (bytes.fromhex(df["secure_data"]) + stamp(df["timestamp"] & 0xFFF, df["padding"],
                                                      bytes.fromhex(df["tag"])))
    cases.append(C(df["can_id"], kat_df, {
        "spsec.msg_type": "AppData", "spsec.plane": 0, "spsec.role": 5,
        "spsec.ciphertext": bytes.fromhex(df["secure_data"])[:5], "spsec.data_len": 5,
        "spsec.padding_count": 1, "spsec.padding_bytes": b"\xff",
        "spsec.timestamp_lsbs": df["timestamp"] & 0xFFF, "spsec.auth_tag": bytes.fromhex(df["tag"])},
        ext=False))
    cases.append(C(0x1A0, dp_frame(seq(0x00, 48), 0x7FF), {
        "spsec.msg_type": "AppData", "spsec.data_len": 48, "spsec.padding_count": 6}, ext=False))
    cases.append(C(0x185, dp_frame(b"", 0x001), {
        "spsec.msg_type": "AppData", "spsec.data_len": 0, "spsec.padding_count": 2,
        "spsec.ciphertext": None}, ext=False))
    cases.append(C(0x18FF5042, dp_frame(seq(0x70, 10), 0x123), {
        "spsec.msg_type": "AppData", "spsec.data_len": 10, "spsec.padding_count": 0,
        "info_has": "id 0x18FF5042"}))

    # Negative: not SPsec, must stay CAN / CAN FD
    cases.append(C(0x18FEF100, seq(0x00, 8), {"claimed": False}, fd=False))      # J1939 EEC1-like
    cases.append(C(0x0CF00400, dp_frame(seq(0, 48), 0x10), {"claimed": False}))   # J1939 FD, bit 25 = 0
    cases.append(C(0x181, seq(0x00, 8), {"claimed": False}, ext=False, fd=False))  # in range, classic
    cases.append(C(0x300, dp_frame(seq(0, 5), 0x10), {"claimed": False}, ext=False))  # out of range
    too_long = seq(0x00, 52) + b"\xff\xff" + stamp(0x10, 2)                         # 52 B payload
    cases.append(C(0x182, too_long, {"claimed": False}, ext=False))
    pad_not_ff = seq(0x00, 5) + b"\x00" + stamp(0x10, 1)
    cases.append(C(0x183, pad_not_ff, {"claimed": False}, ext=False))
    cases.append(C(sess(7, 1, 0xFF, P), seq(0, 8), {"claimed": False}))           # reserved mt 7
    cases.append(C(sess(0, 1, 0xFF, P), seq(0, 16), {"claimed": False}))           # Hello, 16 B
    cases.append(C(cp_id(3, 0x00, 0x42, 0, 5), seq(0, 8), {"claimed": False}))    # undefined mt/prio
    cases.append(C(cp_id(5, 0x21, 9, 0, 0), dp_frame(seq(0, 10), 1), {"claimed": False}))  # Sync mt, prio 5

    # Defined message type at its own priority, other details wrong: claimed
    # by the strict heuristic and labelled reserved/unknown (warning only)
    unk = "Reserved/unknown control plane message"
    cases.append(C(sess(0, 1, 0x05, P), bytes([14, 0xFF, 0xFF, 0xFF]) + seq(0, 16), {
        "spsec.msg_type": unk, "spsec.role": 0, "spsec.ciphertext": bytes([14, 0xFF, 0xFF, 0xFF]) + seq(0, 16),
        "info_has": "Client Hello Request with bits 23-16 = 05h (must be FFh)",
        "expert_has": ["Reserved/unknown"]}))
    cases.append(C(cp_id(6, 0x02, 12, 1, P), seq(0, 5), {
        "spsec.msg_type": unk, "info_has": "CPMT_INTERN_EVT with priority 6 and S/D 1 is not defined"}))
    cases.append(C(cp_id(0, 0x21, 9, 1, 0), dp_frame(seq(0, 10), 1), {
        "spsec.msg_type": unk, "info_has": "CPMT_SYNC with priority 0 and S/D 1"}))  # pre-v1.41 Sync
    cases.append(C(auth_req_id(121) & ~(0xFF << 16) | (0x22 << 16), seq(0, 16), {
        "spsec.msg_type": unk, "info_has": "bits 23-16 = 22h (must be FFh)"}))

    # Known-answer frames (test_vectors/spsec302_kat.json)
    pa = kat["param_auth"]
    cases.append(C(auth_req_id(pa["pid"]), bytes.fromhex(pa["rnd"]), {
        "spsec.msg_type": "Client Parameter Authentication Request", "spsec.pid": pa["pid"]}))
    cases.append(C(pa["response_can_id"], bytes.fromhex(pa["tim"]) + bytes.fromhex(kat["csalt"])
                   + bytes.fromhex(pa["tag"]), {
        "spsec.msg_type": "Server Parameter Authentication Response",
        "spsec.timestamp": int.from_bytes(bytes.fromhex(pa["tim"]), "little"),
        "spsec.csalt": bytes.fromhex(kat["csalt"]), "spsec.auth_tag": bytes.fromhex(pa["tag"])}))
    sf = kat["server_finished"]
    spid = sf["pid"]
    cases.append(C(sess(0, 1, 0xFF, spid), bytes([sf["ks"], 0xFF, 0xFF, 0xFF]) + bytes.fromhex(sf["cli_rnd"]), {
        "spsec.msg_type": "Client Hello Request", "spsec.key_selector": sf["ks"]}))
    cases.append(C(sess(0, 0, 0xFF, spid), bytes.fromhex(sf["srv_rnd"]), {
        "spsec.msg_type": "Server Hello Response", "spsec.random": bytes.fromhex(sf["srv_rnd"])}))
    cases.append(C(sess(1, 1, (sf["cnt"] - 1) & 0xFF, spid), bytes.fromhex(sf["cli_tag"]), {
        "spsec.msg_type": "Client Finished Request", "spsec.counter": (sf["cnt"] - 1) & 0xFF}))
    cases.append(C(sf["can_id"], bytes.fromhex(sf["tag"]), {
        "spsec.msg_type": "Server Finished Response", "spsec.counter": sf["cnt"] & 0xFF,
        "spsec.auth_tag": bytes.fromhex(sf["tag"]), "spsec.session_key_selector": sf["ks"]}))

    # Device Claim Token session and Seed Key Hello (notes, no errors)
    cases.append(C(sess(0, 1, 0xFF, 34), bytes([1, 0xFF, 0xFF, 0xFF]) + seq(0, 16), {
        "spsec.key_selector": 1, "expert_has": ["zero key, not confidential"]}))
    cases.append(C(sess(2, 1, 0x11, 34), seq(0, 8) + TAG, {
        "spsec.msg_type": "Client Read Initiate Request", "spsec.session_key_selector": 1,
        "expert_has": ["zero key, not confidential"]}))
    cases.append(C(sess(0, 1, 0xFF, 35), bytes([13, 0xFF, 0xFF, 0xFF]) + seq(0, 16), {
        "spsec.key_selector": 13, "expert_has": ["ADR 0009"]}))
    return cases


def nodp_cases(kat):
    """No data plane ranges set: AppData stays undissected."""
    df = kat["data_frame"]
    kat_df = (bytes.fromhex(df["secure_data"]) + stamp(df["timestamp"] & 0xFFF, df["padding"],
                                                      bytes.fromhex(df["tag"])))
    return [
        C(df["can_id"], kat_df, {"claimed": False}, ext=False),
        C(0x18FF5042, dp_frame(seq(0x70, 10), 0x123), {"claimed": False}),
        C(SYNC_ID, dp_frame(seq(0xD0, 10), 0x456), {"spsec.msg_type": "Sync Time Broadcast"}),
    ]


def authonly_cases(kat):
    """auth_only = TRUE: Sync/Heartbeat/AppData payloads are plaintext."""
    tim = (0x0102030405060708).to_bytes(8, "little")
    return [
        C(SYNC_ID, dp_frame(tim + (5).to_bytes(2, "little"), 0x708), {
            "spsec.msg_type": "Sync Time Broadcast", "spsec.ciphertext": None,
            "spsec.payload": tim + b"\x05\x00", "spsec.timestamp": 0x0102030405060708,
            "spsec.time_correction": 5, "spsec.timestamp_lsbs": 0x708}),
        C(hb_id(0x02, 121), dp_frame(b"\xff\xff", 0x10), {
            "spsec.msg_type": "Secure Heartbeat Broadcast", "spsec.payload": b"\xff\xff",
            "spsec.reserved": b"\xff\xff"}),
        C(0x181, dp_frame(seq(0x41, 3), 0x10), {
            "spsec.msg_type": "AppData", "spsec.payload": seq(0x41, 3), "spsec.ciphertext": None,
            "spsec.data_len": 3}, ext=False),
    ]


def loose_cases(kat):
    """heur_loose = TRUE: unknown and malformed control plane frames are claimed."""
    P = 120
    return [
        C(sess(7, 1, 0xFF, P), seq(0, 8), {
            "spsec.msg_type": "Reserved/unknown control plane message", "spsec.role": 0,
            "info_has": "reserved message type 7", "expert_has": ["Reserved/unknown"]}),
        C(sess(0, 1, 0x05, P), bytes([14, 0xFF, 0xFF, 0xFF]) + seq(0, 16), {
            "spsec.msg_type": "Reserved/unknown control plane message",
            "info_has": "Client Hello Request with bits 23-16 = 05h (must be FFh)"}),
        C(cp_id(6, 0x02, 12, 1, P), seq(0, 5), {
            "spsec.msg_type": "Reserved/unknown control plane message",
            "info_has": "CPMT_INTERN_EVT with priority 6 and S/D 1 is not defined"}),
        C(cp_id(0, 0x21, 9, 1, 0), dp_frame(seq(0, 10), 1), {
            "spsec.msg_type": "Reserved/unknown control plane message"}),   # pre-v1.41 Sync (S/D = 1)
        # Deliberately malformed: proves that the error check fires
        C(sess(0, 1, 0xFF, P), seq(0, 16), {
            "spsec.msg_type": "Client Hello Request", "errors": 1,
            "expert_has": ["Length 16, expected 20"]}),
        C(SYNC_ID, seq(0, 10) + stamp(0x10, 15), {
            "spsec.msg_type": "Sync Time Broadcast", "errors": 1,
            "expert_has": ["Padding count 15 larger"]}),
    ]


def decodeas_cases(kat):
    """Decode As can.subdissector -> spsec: every frame is dissected, no range needed."""
    df = kat["data_frame"]
    kat_df = (bytes.fromhex(df["secure_data"]) + stamp(df["timestamp"] & 0xFFF, df["padding"],
                                                      bytes.fromhex(df["tag"])))
    return [
        C(df["can_id"], kat_df, {"spsec.msg_type": "AppData", "spsec.data_len": 5,
                                 "spsec.padding_count": 1}, ext=False),
        C(SYNC_ID, dp_frame(seq(0xD0, 10), 0x456), {"spsec.msg_type": "Sync Time Broadcast"}),
        C(sess(7, 1, 0xFF, 120), seq(0, 8), {"spsec.msg_type": "Reserved/unknown control plane message"}),
        # Forced onto a classic 8-byte frame: shown as malformed AppData
        C(0x18FEF100, seq(0x00, 8), {"spsec.msg_type": "AppData", "errors": 1,
                                     "expert_has": ["Length 8, expected at least 10"]}, fd=False),
    ]


RUNS = [
    ("main", {"spsec.dp_ranges_std": "0x180-0x1FF", "spsec.dp_ranges_ext": "0x18FF5000-0x18FF50FF",
              "spsec.auth_only": "FALSE", "spsec.heur_loose": "FALSE"}, main_cases),
    ("nodp", {"spsec.dp_ranges_std": "", "spsec.dp_ranges_ext": "",
              "spsec.auth_only": "FALSE", "spsec.heur_loose": "FALSE"}, nodp_cases),
    ("authonly", {"spsec.dp_ranges_std": "0x181", "spsec.dp_ranges_ext": "",
                  "spsec.auth_only": "TRUE", "spsec.heur_loose": "FALSE"}, authonly_cases),
    ("loose", {"spsec.dp_ranges_std": "", "spsec.dp_ranges_ext": "",
               "spsec.auth_only": "FALSE", "spsec.heur_loose": "TRUE"}, loose_cases),
    ("decodeas", {"spsec.dp_ranges_std": "", "spsec.dp_ranges_ext": "",
                  "spsec.auth_only": "FALSE", "spsec.heur_loose": "FALSE"}, decodeas_cases,
     ["-d", "can.subdissector,spsec"]),
]

# --- tshark ------------------------------------------------------------------


class Tshark:
    def __init__(self, dissector, workdir):
        self.dissector = dissector
        self.env = dict(os.environ)
        cfg = os.path.join(workdir, "wsconfig")
        os.makedirs(cfg, exist_ok=True)
        # Hermetic: no personal preferences, profiles or plugins.
        self.env["WIRESHARK_CONFIG_DIR"] = cfg
        self.env["XDG_CONFIG_HOME"] = cfg
        self.env["HOME"] = workdir

    def fields(self, pcap, prefs, extra=()):
        cmd = ["tshark", "-n", "-r", pcap, "-X", "lua_script:" + self.dissector, *extra,
               "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=|"]
        for k, v in prefs.items():
            cmd += ["-o", f"{k}:{v}"]
        for f in FIELDS:
            cmd += ["-e", f]
        res = subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=60)
        if res.returncode != 0 or "Lua: Error" in res.stderr or "Lua Error" in res.stderr:
            raise RuntimeError(f"tshark failed ({res.returncode}): {res.stderr.strip()}")
        # Fail on Lua, error or preference messages; ignore benign notices
        # such as the "Running as user root" warning in containers.
        bad = [ln for ln in res.stderr.splitlines()
               if any(w in ln.lower() for w in ("lua", "error", "preference", "invalid", "unknown"))]
        if bad:
            raise RuntimeError("tshark stderr: " + " / ".join(bad))
        rows = []
        for line in res.stdout.splitlines():
            vals = line.split("\t")
            vals += [""] * (len(FIELDS) - len(vals))
            rows.append(dict(zip(FIELDS, vals)))
        return rows


def parse_int(s):
    return int(s, 0) if s.lower().startswith("0x") else int(s)


def check_row(row, expect):
    errs = []
    claimed = expect.get("claimed", True)
    proto = row["_ws.col.protocol"]
    if claimed:
        if proto != "SPsec":
            errs.append(f"protocol {proto!r}, expected SPsec")
        if row["data.data"]:
            errs.append("undissected data.data on a claimed frame (duplicate Data item)")
    else:
        if proto not in ("CAN", "CANFD"):
            errs.append(f"protocol {proto!r}, expected CAN/CANFD (not claimed)")
        if row["spsec.msg_type"]:
            errs.append(f"claimed as {row['spsec.msg_type']!r}")
    if row["_ws.lua.error"]:
        errs.append("Lua error")
    sev = [parse_int(s) for s in row["_ws.expert.severity"].split("|") if s]
    n_err = sum(1 for s in sev if s >= SEV_ERROR)
    # Expert infos of the Malformed group add a hidden _ws.malformed item, so
    # it must be present exactly on the frames that are meant to be malformed.
    if bool(row["_ws.malformed"]) != (expect.get("errors", 0) > 0):
        errs.append(f"_ws.malformed {'set' if row['_ws.malformed'] else 'not set'}")
    if n_err != expect.get("errors", 0):
        errs.append(f"{n_err} expert errors, expected {expect.get('errors', 0)}: "
                    f"{row['_ws.expert.message']}")
    for sub in expect.get("expert_has", []):
        if sub not in row["_ws.expert.message"]:
            errs.append(f"expert info lacks {sub!r}: {row['_ws.expert.message']!r}")
    if "info_has" in expect and expect["info_has"] not in row["_ws.col.info"]:
        errs.append(f"Info {row['_ws.col.info']!r} lacks {expect['info_has']!r}")
    for k, v in expect.items():
        if k in ("claimed", "errors", "expert_has", "info_has"):
            continue
        got = row[k]
        if v is None:
            if got:
                errs.append(f"{k} = {got!r}, expected empty")
            continue
        vals = got.split("|") if got else []
        if isinstance(v, list):
            want = v
        else:
            want = [v]
        try:
            if isinstance(want[0], int):
                ok = [parse_int(x) for x in vals] == want
            elif isinstance(want[0], bytes):
                ok = [x.replace(":", "").lower() for x in vals] == [w.hex() for w in want]
            else:
                ok = vals == want
        except ValueError:
            ok = False
        if not ok:
            errs.append(f"{k} = {got!r}, expected {v!r}")
    return errs


def run_synthetic(ts, workdir, kat):
    failures = 0
    total = 0
    for run in RUNS:
        name, prefs, gen = run[:3]
        extra = run[3] if len(run) > 3 else []
        cases = gen(kat)
        pcap = os.path.join(workdir, f"{name}.pcap")
        write_pcap(pcap, [(c[0], c[1], c[2], c[3]) for c in cases])
        rows = ts.fields(pcap, prefs, extra)
        if len(rows) != len(cases):
            print(f"FAIL [{name}] {len(rows)} rows for {len(cases)} frames")
            failures += 1
            continue
        run_fail = 0
        for i, (case, row) in enumerate(zip(cases, rows), start=1):
            total += 1
            errs = check_row(row, case[4])
            if errs:
                run_fail += 1
                print(f"FAIL [{name}] frame {i} id=0x{case[0]:X} len={len(case[1])}: {row['_ws.col.info']}")
                for e in errs:
                    print(f"       {e}")
        failures += run_fail
        print(f"{'PASS' if run_fail == 0 else 'FAIL'} [{name}] {len(cases) - run_fail}/{len(cases)} "
              f"frames as expected")
    return failures, total


def run_fixture(ts, fixtures, workdir):
    """Recorded e2e capture (wireshark/README.md, "Tests")."""
    meta_path = os.path.join(fixtures, "e2e_capture.json")
    if not os.path.exists(meta_path):
        print(f"SKIP [fixture] no recorded capture in {fixtures}")
        return 0
    with open(meta_path) as fh:
        meta = json.load(fh)
    failures = 0
    for cap in meta["captures"]:
        # tshark may run sandboxed (AppArmor): read a copy in the work directory.
        pcap = os.path.join(workdir, "fixture_" + cap["file"])
        shutil.copyfile(os.path.join(fixtures, cap["file"]), pcap)
        os.chmod(pcap, 0o644)
        rows = ts.fields(pcap, cap["prefs"])
        counts = {}
        bad = 0
        for row in rows:
            n_err = sum(1 for s in row["_ws.expert.severity"].split("|") if s and parse_int(s) >= SEV_ERROR)
            if row["_ws.malformed"] or row["_ws.lua.error"] or n_err:
                bad += 1
                print(f"FAIL [fixture {cap['file']}] frame {row['frame.number']}: {row['_ws.col.info']} "
                      f"{row['_ws.expert.message']}")
            if row["_ws.col.protocol"] == "SPsec":
                if row["data.data"]:
                    bad += 1
                    print(f"FAIL [fixture {cap['file']}] frame {row['frame.number']}: data.data left")
                key = row["spsec.msg_type"]
            else:
                key = "(not SPsec)"
            counts[key] = counts.get(key, 0) + 1
        for key, need in cap["min_counts"].items():
            if counts.get(key, 0) < need:
                bad += 1
                print(f"FAIL [fixture {cap['file']}] {key!r}: {counts.get(key, 0)} < {need}")
        for key, allowed in cap.get("max_counts", {}).items():
            if counts.get(key, 0) > allowed:
                bad += 1
                print(f"FAIL [fixture {cap['file']}] {key!r}: {counts.get(key, 0)} > {allowed}")
        summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        print(f"{'PASS' if bad == 0 else 'FAIL'} [fixture {cap['file']}] {len(rows)} frames: {summary}")
        failures += bad
    return failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dissector", required=True)
    ap.add_argument("--workdir")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--fixtures", default=FIXTURES, help="directory with e2e_capture.json")
    ap.add_argument("--only-fixtures", action="store_true")
    args = ap.parse_args()
    if not shutil.which("tshark"):
        print("ERROR: tshark not installed")
        return 1
    workdir = args.workdir or tempfile.mkdtemp(prefix="spsec_ws_")
    os.makedirs(workdir, exist_ok=True)
    # tshark may run sandboxed: load a world-readable copy.
    lua = os.path.join(workdir, "spsec.lua")
    shutil.copyfile(args.dissector, lua)
    os.chmod(lua, 0o644)
    with open(KAT_JSON) as fh:
        kat = json.load(fh)
    ts = Tshark(lua, workdir)
    failures, total = 0, 0
    try:
        if not args.only_fixtures:
            failures, total = run_synthetic(ts, workdir, kat)
        failures += run_fixture(ts, args.fixtures, workdir)
    except RuntimeError as exc:
        print(f"FAIL {exc}")
        failures += 1
    finally:
        if not args.keep and not args.workdir:
            shutil.rmtree(workdir, ignore_errors=True)
        elif args.keep:
            print(f"kept {workdir}")
    print(f"[wireshark-test] {'PASS' if failures == 0 else 'FAIL'} ({total} synthetic frames, "
          f"{failures} failures)")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
