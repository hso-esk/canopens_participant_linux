# SPsec Wireshark dissector (CAN FD)

`spsec.lua` dissects SPsec frames on CAN FD for Wireshark/tshark 4.x (Lua 5.4).
Ground truth: SPsec302 CAN FD Mapping v1.42 and SPsec201 v1.37 (24-10-2026);
section numbers below are SPsec302 v1.42. Where the participant in this
repository differs from the specification figures, the dissector follows
the participant and says so (Sync/Heartbeat encryption, segment padding).

It does not decrypt. Session frames (§6.2, §6.3) and, by default, data plane
payloads are shown as ciphertext.

## Use

```bash
wireshark -X lua_script:wireshark/spsec.lua -k -i vcan0
tshark -r capture.pcapng -X lua_script:wireshark/spsec.lua -o spsec.dp_ranges_std:0x000-0x7FF
```

or copy `spsec.lua` to `~/.local/lib/wireshark/plugins/` (only one copy may be
loaded; two copies fail with a duplicate protocol error).

Frames are found two ways:

- **Heuristic on `can`** (on by default, strict). Claims a 29-bit frame with
  bit 25 = 1 and bit 24 = 0 (§1.1, Figure 4) when (priority, message type,
  S/D) is a defined message (table below), bits 23-16 hold the defined value
  where one is fixed, and the length is right. It also claims, as
  "Reserved/unknown control plane message", a frame whose message type is
  defined and sent at that type's own priority but is otherwise wrong (a
  Hello whose bits 23-16 are not FFh, an Internal Event with S/D = 1, a Sync
  with S/D = 1). J1939/J1939 FD (bit 25 = 0), CANopen, reserved message types
  and anything else are left alone. Data plane frames are claimed only for
  the ID ranges set in the preferences.
- **Decode As** (`can.subdissector` -> SPsec) dissects every frame handed
  over: control plane IDs as above, everything else as a data plane frame.

## Preferences

| Name (`-o spsec.<name>:<value>`) | Default | Meaning |
|---|---|---|
| `dp_ranges_std` | empty | 11-bit CAN IDs or ranges (`0x180-0x1FF,0x281`) that carry SPsec data plane frames |
| `dp_ranges_ext` | empty | 29-bit CAN IDs or ranges for data plane frames; control plane IDs always win |
| `auth_only` | FALSE | Data plane payload is not encrypted (auth-only mode): decode Sync `tim`/`cor`, Heartbeat `FFFFh`, AppData payload as plaintext |
| `heur_loose` | FALSE | Heuristic also claims unknown or malformed frames with bit 25 = 1, bit 24 = 0 (labelled "Reserved/unknown control plane message" or flagged as malformed) |

Data plane decoding is opt-in because a data plane frame (CANopen FD or
J1939 FD ID, payload, FFh padding, 10-byte Security Stamp, §2.9) has no
marker of its own. A frame in a configured range is claimed only when its
length is a valid CAN FD length of 12-64 bytes, the 4-bit padding count fits
(payload = L - 10 - padding, 0..48 bytes, §1.2) and the padding bytes are FFh.
Classic CAN frames (8 bytes at most) cannot carry the 10-byte stamp.

**This participant keeps CANopen identifiers 11-bit** (SPsec302 v1.42): the
secured CANopen frames on its secure bus have 11-bit IDs 000h-7FFh, so use
`dp_ranges_std` for captures of this implementation; only control plane
frames (bit 25 set) are 29-bit. Older builds (before 2026-10-29) sent every
frame with a 29-bit ID; for such captures use `dp_ranges_ext`.

## Messages (control plane, §6, §7)

| Message | CAN ID priority / bits 23-16 / mt / S/D | Data length | Body |
|---|---|---|---|
| Client Hello Request | 7 / FFh / 0 / 1 | 20 | ks, FFFFFFh, rnd (16) |
| Server Hello Response | 7 / FFh / 0 / 0 | 16 | rnd (16) |
| Client Finished Request, Server Finished Response | 7 / cnt / 1 / 1, 0 | 8 | tag |
| Client Read Initiate Request, Server Read Initiate Response | 7 / cnt / 2 / 1, 0 | 16 | ciphertext (8) + tag |
| Client Read Segment Request | 7 / cnt / 3 / 1 | 8 | tag |
| Server Read Segment Response | 7 / cnt / 3 / 0 | 12-64 | ciphertext + tag + FFh padding |
| Client Write Initiate Request, Server Write Initiate Response | 7 / cnt / 4 / 1, 0 | 16 | ciphertext (8) + tag |
| Client Write Segment Request | 7 / cnt / 5 / 1 | 12-64 | ciphertext + tag + FFh padding |
| Server Write Segment Response | 7 / cnt / 5 / 0 | 12 | ciphertext (4: err, FFFFFFh) + tag |
| Client Terminate Request, Server Terminate Response | 7 / cnt / 6 / 1, 0 | 8 | tag |
| Client Parameter Authentication Request | 2 / FFh / 8 / 0 | 16 | rnd (16) |
| Server Parameter Authentication Response | 1 / 23h / 8 / 1 | 24 | tim (8), csalt (8), tag |
| Sync Time Broadcast | 0 / 21h / 9 / 0, pid 00h | 20 | tim, cor (encrypted by default), Security Stamp |
| Secure Heartbeat Broadcast | 4 / st / 10 / 0 | 12 | FFFFh (encrypted by default), Security Stamp |
| Internal SPsec Event | 6 / st / 12 / 0 | 5 | dat (LE32), reg |

Bit 7 is the addressing mode (S/D, §2.1: 0 = pid is the source, 1 = pid is
the destination), not the direction. The request/response role is per
message type (`spsec.role`): session requests use destination addressing,
the parameter authentication request uses source addressing and its
response destination addressing; broadcasts use source addressing.

Anything else with bit 25 = 1 and bit 24 = 0 (a Hello whose bits 23-16 are
not FFh, an Internal Event with S/D = 1, a Sync with S/D = 1 as drafts before
v1.41 sent it, and, with `heur_loose` or Decode As, a reserved message type)
is a "Reserved/unknown control plane message", with the reason in the Info
column. The participant itself treats such frames as data plane frames
(`can_protocol_parse_received_frame` in `spsec_can_protocol/spsec_protocol_can.c`).

The Initiate bodies (`reg`, `err`, `len`) and the Write Segment Response
`err` are inside the session ciphertext and are not shown. A Device Claim
Token session (key selector 1) uses an all-zero key, so anyone holding the
Hello frames can derive its session key; the dissector marks such sessions
("zero key, not confidential") but does not decrypt them.

### Segment padding (heuristic)

Read Segment Responses and Write Segment Requests put the FFh padding behind
the tag (§6.2.4, §6.3.3); the participant pads to the next valid CAN FD
length (`participant_channel_can.c`, `next_canfd_dlc`). The data length is
agreed in the encrypted Initiate, so the dissector infers it: of a frame of
length L, at most L - (valid length below L) - 1 trailing bytes can be padding
(3 for 12-24, 7 for 32, 15 for 48 and 64), and trailing FFh within that bound
are taken as padding. Examples: a 1-byte register gives 1 + 8 = 9 bytes,
sent as 12 (3 padding); a 32-byte key 40 bytes sent as 48 (8 padding); a
56-byte segment exactly 64 (none); a final 45-byte segment 53 bytes sent as
64 (11 padding). When the tag ends in FFh (about 1 frame in 256) the split
is off by one or more bytes; every segment carries the expert note
`spsec.padding.heuristic`. A live run on 2026-10-29 showed one such frame
among 27 Write Segment Requests (48 bytes shown as 31 data + 9 padding
instead of 32 + 8); the committed fixture, from a later run, has none.

### Sync Time and Heartbeat payload: encrypted or not

The figures of §6.6.1 and §6.7.1 show `tim`, `cor` and `FFFFh` in clear. §2.9
makes encryption of the data in front of the padding and Security Stamp a
global setting, and §5.3 applies it to all data plane traffic. The
participant sends Sync Time and Heartbeat through the same data plane path
as application frames: `participant_send_timesync_broadcast`
(`spsec_participant/session_loops_common.c`) and the heartbeat sender
(`spsec_participant/session_heartbeat.c`) call
`participant_handle_secure_message`, which encrypts with the Communication
Key unless `--auth-only` is set (`encrypt_insec_payload`,
`session_appdata.c`). On a bus of this participant the payload is therefore
ciphertext by default; set `auth_only` for networks running in
authentication-only mode. The stamp structure (timestamp LSBs, padding
count, tag) is shown in both cases.

## Field schema

Names are stable; a C plugin is meant to use the same ones.

| Field | Type | Meaning |
|---|---|---|
| `spsec.can_id` | uint32 | CAN ID (29 or 11 bit) |
| `spsec.plane` | uint8 | 0 data plane, 1 control plane |
| `spsec.priority` | uint8 | Bits 28-26 (§6 priority list) |
| `spsec.service` | uint8 | Bits 23-16, raw |
| `spsec.counter` | uint8 | Bits 23-16 as shared message counter LSB (session frames except Hello) |
| `spsec.ext_priority` | uint8 | Bits 23-16 as extended priority (21h Sync, 23h auth response) |
| `spsec.cpmt` | uint8 | Message type, bits 15-8 (§2.12) |
| `spsec.addressing` | uint8 | S/D, bit 7: 0 source, 1 destination |
| `spsec.pid` | uint8 | Participant ID, bits 6-0 |
| `spsec.role` | uint8 | 0 unknown, 1 request, 2 response, 3 broadcast, 4 event, 5 data plane |
| `spsec.msg_type` | string | Message name ("Client Hello Request", "AppData", ...) |
| `spsec.key_selector` | uint8 | §2.7: 1 Device Claim Token, 13 Seed, 14 Integrator, 15 Provisioning |
| `spsec.reserved` | bytes | Reserved bytes (FFh expected) |
| `spsec.random` | bytes | 128-bit random value (Hello, parameter authentication request) |
| `spsec.auth_tag` | bytes | 64-bit authentication tag |
| `spsec.ciphertext` | bytes | Encrypted data (session bodies, encrypted data plane payload) |
| `spsec.payload` | bytes | Plaintext data plane payload (`auth_only`) |
| `spsec.data_len` | uint8 | Data length in front of tag or padding (generated) |
| `spsec.padding_count` | uint8 | Padding bytes: stamp bits 12-15, or inferred for segments |
| `spsec.padding_bytes` | bytes | The FFh padding |
| `spsec.sec_stamp` | bytes | Security Stamp, 10 bytes (§2.9) |
| `spsec.timestamp_lsbs` | uint16 | Stamp bits 0-11 |
| `spsec.timestamp` | uint64 | 64-bit timestamp `tim` (auth response; Sync with `auth_only`) |
| `spsec.time_correction` | uint16 | Sync `cor` (`auth_only`) |
| `spsec.csalt` | bytes | Communication Key Derivation Salt (64 bit, §6.5.2) |
| `spsec.hb_state` | uint8 | Heartbeat `st`, CAN ID bits 23-16 |
| `spsec.event_state` | uint8 | Internal Event `st` (CAN ID), and the status in a 50h event |
| `spsec.state` | uint8 | Status bits 0-3: 0 Not set, 1 Waiting, 2 Secure, 3 Warning, 4 Configuration, 5 Shutdown |
| `spsec.alert` | uint8 | Status bit 7, alert flag |
| `spsec.event_reg` | uint8 | Internal Event register number (named, §2.3) |
| `spsec.event_data` | uint32 | Internal Event register data |
| `spsec.event_code` | uint16 | Security event code of a 51h event (§8.2) |
| `spsec.session_key_selector` | uint8 | Key selector of the Client Hello that opened the session (generated) |
| `spsec.session_hello_frame` | framenum | Frame of that Client Hello |
| `spsec.reg`, `spsec.err`, `spsec.len` | uint8/uint8/uint32 | Reserved for decrypting tools (Initiate and segment response fields); not filled here |

Expert infos: `spsec.length.invalid` (error), `spsec.padding.invalid`
(error), `spsec.payload.too_long` (error), `spsec.unknown`,
`spsec.reserved.unexpected`, `spsec.padding.not_ff`,
`spsec.payload.unexpected_length`, `spsec.key_selector.reserved`,
`spsec.pid.reserved` (warnings), `spsec.padding.heuristic`,
`spsec.padding.excess`, `spsec.session.dct`,
`spsec.key_selector.seed_refused` (notes; a Seed Key Hello is allowed by
SPsec201 §4.6 and §6.1.1 but refused by this participant, ADR 0009).

## Tests

```bash
tests/run_wireshark_dissector_test.sh          # ctest: wireshark_dissector
```

`tests/wireshark/spsec_dissector_test.py` writes pcaps of every message type
with the participant's sizes, padded segments, data plane frames with the ID
range preferences, negative cases (J1939, out-of-range, payload over 48
bytes, padding not FFh, unknown control plane IDs, a tag ending in FFh), a
Decode As run (`-d can.subdissector,spsec`), the known-answer frames of `test_vectors/spsec302_kat.json`, and replays the
recorded e2e capture in `tests/wireshark/fixtures/`. Each frame is compared
field by field (`tshark -T fields`); claimed frames must have no
`data.data`, and expert errors / `_ws.malformed` must appear exactly on the
frames built to be malformed. tshark runs with an empty configuration
directory, and reads copies of the dissector and pcaps from a temporary
directory (tshark may run under AppArmor).

Live capture (opt-in; `tests/wireshark_live_capture.sh` starts three participants and the configurator and writes the fixtures here):

```bash
sudo ./setup_vcan.sh 19     # once: vcan0..vcan19 with MTU 72 (needs root)
tests/wireshark_live_capture.sh --update-fixture
```

It runs the basic end-to-end scenario on vcan16 (secure) and vcan17-19
(insecure), captures them with `tests/wireshark/capture_can.py` (a plain
CAN_RAW socket, no root, no dumpcap/candump), and checks that every secure
bus frame is SPsec, that there are no unknown control plane messages,
malformed frames or expert errors, and that every message type occurs.
With `--update-fixture` it stores the capture for the ctest replay (`wireshark_dissector`). The live capture itself is not a ctest: run it by hand.
