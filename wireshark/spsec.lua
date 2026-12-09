-- /*
--  * Copyright (c) 2026
--  *
--  * Hochschule Offenburg, University of Applied Sciences
--  * Institute for reliable Embedded Systems
--  * and Communications Electronic (ivESK)
--  *
--  * This file is licensed as described in the "LICENSE" file
--  * included within the root folder of this work.
--  */

-- SPsec dissector for CAN FD (Wireshark 4.x, Lua 5.4).
--
-- Ground truth: SPsec302 CAN FD Mapping v1.42 and SPsec201 Generic
-- Specification v1.37 (both 24-10-2026). Section numbers below are those of
-- SPsec302 v1.42. The wire format of the participant in this repository
-- (spsec_can_protocol/, spsec_participant/) is the second reference; where it
-- differs from the figures this file follows the participant and says so.
--
-- Field schema, preferences and limits: wireshark/README.md.
--
-- Nothing here decrypts. Session frames (§6.2, §6.3) and, unless the
-- auth-only preference is set, data plane frames are shown as ciphertext.

set_plugin_info({
    version = "1.42.0",
    author = "ivESK, Hochschule Offenburg",
    description = "SPsec (SPsec302 v1.42 CAN FD mapping) dissector",
})

local spsec = Proto("spsec", "SPsec (CAN FD)")

---------------------------------------------------------------------------
-- Constants and value strings
---------------------------------------------------------------------------

local TAG_LEN = 8
local STAMP_LEN = 10          -- §2.9: 2 bytes ts/padding + 64 bit tag
local DP_MAX_PAYLOAD = 48     -- §1.2

-- Valid CAN FD data lengths above 8 and the valid length below each (§1.2;
-- participant_channel_can.c next_canfd_dlc, participant_channel_calculate_padding).
local PREV_VALID = { [12] = 8, [16] = 12, [20] = 16, [24] = 20, [32] = 24, [48] = 32, [64] = 48 }
local VALID_FD = { 12, 16, 20, 24, 32, 48, 64 }

local function next_valid(n)
    if n <= 8 then return n end
    for _, v in ipairs(VALID_FD) do
        if n <= v then return v end
    end
    return nil
end

-- §2.12
local cpmt_names = {
    [0] = "CPMT_SESS_HELLO", [1] = "CPMT_SESS_FINISH", [2] = "CPMT_SESS_RDINIT",
    [3] = "CPMT_SESS_RDSEG", [4] = "CPMT_SESS_WRINIT", [5] = "CPMT_SESS_WRSEG",
    [6] = "CPMT_SESS_TERMINATE", [7] = "Reserved", [8] = "CPMT_AUTH",
    [9] = "CPMT_SYNC", [10] = "CPMT_HB", [11] = "Reserved", [12] = "CPMT_INTERN_EVT",
}

-- §6, Figure 4
local priority_names = {
    [0] = "Sync time broadcast", [1] = "Parameter authentication response",
    [2] = "Parameter authentication request", [3] = "Reserved",
    [4] = "Secure heartbeat broadcast", [5] = "Reserved",
    [6] = "Internal control plane", [7] = "SPsec secure session",
}

local plane_names = { [0] = "Data plane", [1] = "Control plane" }

-- §2.1: bit 7 of the CAN ID
local addressing_names = {
    [0] = "Source (pid is the sender)",
    [1] = "Destination (pid is the receiver)",
}

local ROLE_UNKNOWN, ROLE_REQ, ROLE_RESP, ROLE_BCAST, ROLE_EVENT, ROLE_DATA = 0, 1, 2, 3, 4, 5
local role_names = {
    [ROLE_UNKNOWN] = "Unknown",
    [ROLE_REQ] = "Request (Client to Server)",
    [ROLE_RESP] = "Response (Server to Client)",
    [ROLE_BCAST] = "Broadcast",
    [ROLE_EVENT] = "Event (SPsec sublayer to application)",
    [ROLE_DATA] = "Data plane frame",
}

-- §2.7
local KS_DCT, KS_SEED, KS_INTEGRATOR, KS_PROVISIONING = 1, 13, 14, 15
local key_selector_names = {
    [0] = "Reserved",
    [KS_DCT] = "Device Claim Token (all zeros)",
    [KS_SEED] = "Seed Key",
    [KS_INTEGRATOR] = "Integrator Key",
    [KS_PROVISIONING] = "Provisioning Key",
}
for i = 2, 12 do key_selector_names[i] = "Reserved" end

-- SPsec201 v1.37 §2.3.4.1, SPsec302 §2.2
local state_names = {
    [0] = "Not set", [1] = "Waiting", [2] = "Secure", [3] = "Warning",
    [4] = "Configuration", [5] = "Shutdown",
}
local alert_names = { [0] = "Not set", [1] = "Set (Security Event)" }

-- §6 "Error Codes". The err field is inside the ciphertext of the Initiate
-- and Write Segment responses; the names are declared for decrypting tools.
local error_names = {
    [0x00] = "No error", [0x01] = "Write failure", [0x02] = "Register not found",
    [0x03] = "Client receive buffer too small",
    [0x04] = "Client requested data length to write too large",
    [0x05] = "Client requested data length to write too small",
    [0x06] = "Read access to this register not allowed",
    [0x07] = "Write access to this register not allowed",
    [0x08] = "Unallowed key (register not accessible with this key)",
    [0x09] = "Register already set",
    [0x0A] = "Key set not complete",
}

-- §2.3; D0h-D3h are manufacturer specific registers of this implementation.
local register_names = {
    [0x21] = "Provisioning Key", [0x22] = "Integrator Key", [0x23] = "Seed Key",
    [0x31] = "Provisioning Key Salt", [0x32] = "Integrator Key Salt", [0x33] = "Seed Key Salt",
    [0x41] = "Provisioning Key ID", [0x42] = "Integrator Key ID", [0x43] = "Seed Key ID",
    [0x50] = "SPsec Status", [0x51] = "SPsec Last Security Event",
    [0x57] = "SPsec Core Version Information", [0x58] = "SPsec Generic Version Information",
    [0x59] = "SPsec Mapping Version Information",
    [0x60] = "Participant ID", [0x61] = "Secure Heartbeat Timing",
    [0x62] = "Reserved (Secure Heartbeat Monitoring, removed in v1.41)",
    [0x63] = "Sync Role Activation", [0x64] = "Timestamp Validity Bits",
    [0x7B] = "CAN FD Bit Rate", [0x7D] = "Device Reset",
    [0x7E] = "Manufacturer Reset to Uncommissioned", [0x7F] = "Manufacturer Reset to Default",
    [0x81] = "Device Identification", [0x82] = "MCU Serial Number",
    [0xD0] = "Code Update Capabilities (manufacturer specific)",
    [0xD1] = "Public Authentication Key (manufacturer specific)",
    [0xD2] = "Code Update File (manufacturer specific)",
}

-- §8.2
local event_code_names = {
    [0x0000] = "NO_SEC_EVENT",
    [0x5E01] = "SESS_HELLO_KEY_NOT_FOUND", [0x5E02] = "SESS_FINISH_AUTH_FAILURE",
    [0x5E03] = "SESS_RESPONSE_TIMEOUT", [0x5E04] = "SESS_TIMEOUT",
    [0x5E05] = "SESS_KEY_AUTH_FAILURE",
    [0xFE00] = "SNC_REQ_AUTH_FAILURE", [0xFE01] = "SNC_REQ_TIMEOUT",
    [0xFE0E] = "SNC_REFR_AUTH_FAILURE", [0xFE0F] = "SNC_REFR_TIMEOUT",
    [0xEE00] = "SDP_AUTH_FAILURE",
    [0xDE01] = "DLL_RX_OVERRUN", [0xDE02] = "DLL_TX_OVERRUN",
    [0xDE03] = "DLL_ADRID_GUARD", [0xDE04] = "DLL_DUP_FRAME_IGNORED",
}
for pid = 0, 0xFF do
    event_code_names[0xEF00 + pid] = string.format("SDP_HB_LOSS (Participant %d)", pid)
end

local function name_of(tbl, v, default)
    return tbl[v] or default or "Reserved"
end

---------------------------------------------------------------------------
-- Fields (prefix spsec.; schema in wireshark/README.md)
---------------------------------------------------------------------------

local F = {
    can_id        = ProtoField.uint32("spsec.can_id", "CAN ID", base.HEX),
    plane         = ProtoField.uint8("spsec.plane", "Plane", base.DEC, plane_names),
    priority      = ProtoField.uint8("spsec.priority", "Priority (bits 28-26)", base.DEC, priority_names),
    service       = ProtoField.uint8("spsec.service", "Service specific (bits 23-16)", base.HEX),
    counter       = ProtoField.uint8("spsec.counter", "Shared message counter (LSB)", base.HEX),
    ext_priority  = ProtoField.uint8("spsec.ext_priority", "Extended priority", base.HEX),
    cpmt          = ProtoField.uint8("spsec.cpmt", "Message type (bits 15-8)", base.DEC, cpmt_names),
    addressing    = ProtoField.uint8("spsec.addressing", "Addressing S/D (bit 7)", base.DEC, addressing_names),
    pid           = ProtoField.uint8("spsec.pid", "Participant ID (bits 6-0)", base.DEC),
    role          = ProtoField.uint8("spsec.role", "Role", base.DEC, role_names),
    msg_type      = ProtoField.string("spsec.msg_type", "Message"),

    key_selector  = ProtoField.uint8("spsec.key_selector", "Key selector", base.DEC, key_selector_names),
    reserved      = ProtoField.bytes("spsec.reserved", "Reserved"),
    random        = ProtoField.bytes("spsec.random", "Random value"),
    auth_tag      = ProtoField.bytes("spsec.auth_tag", "Authentication tag"),
    ciphertext    = ProtoField.bytes("spsec.ciphertext", "Ciphertext"),
    payload       = ProtoField.bytes("spsec.payload", "Payload (plaintext)"),
    data_len      = ProtoField.uint8("spsec.data_len", "Data length", base.DEC),
    padding_count = ProtoField.uint8("spsec.padding_count", "Padding count", base.DEC),
    padding_bytes = ProtoField.bytes("spsec.padding_bytes", "Padding"),
    sec_stamp     = ProtoField.bytes("spsec.sec_stamp", "Security Stamp"),
    timestamp_lsbs = ProtoField.uint16("spsec.timestamp_lsbs", "Timestamp LSBs (12 bits)", base.HEX),
    timestamp     = ProtoField.uint64("spsec.timestamp", "Timestamp (0.1 ms ticks)", base.DEC),
    time_correction = ProtoField.uint16("spsec.time_correction", "Time correction", base.DEC),
    csalt         = ProtoField.bytes("spsec.csalt", "Communication Key Derivation Salt"),

    hb_state      = ProtoField.uint8("spsec.hb_state", "Participant status (st)", base.HEX),
    event_state   = ProtoField.uint8("spsec.event_state", "Participant status (st)", base.HEX),
    state         = ProtoField.uint8("spsec.state", "State (bits 0-3)", base.DEC, state_names),
    alert         = ProtoField.uint8("spsec.alert", "Alert flag (bit 7)", base.DEC, alert_names),
    event_reg     = ProtoField.uint8("spsec.event_reg", "Register", base.HEX, register_names),
    event_data    = ProtoField.uint32("spsec.event_data", "Register data", base.HEX),
    event_code    = ProtoField.uint16("spsec.event_code", "Security event", base.HEX, event_code_names),

    session_ks    = ProtoField.uint8("spsec.session_key_selector", "Session key selector", base.DEC, key_selector_names),
    session_hello = ProtoField.framenum("spsec.session_hello_frame", "Client Hello in frame"),

    -- Declared for decrypting tools; never filled by this dissector (the
    -- fields sit inside the ciphertext, §6.2, §6.3).
    reg           = ProtoField.uint8("spsec.reg", "Register number", base.HEX, register_names),
    err           = ProtoField.uint8("spsec.err", "Error code", base.HEX, error_names),
    len           = ProtoField.uint32("spsec.len", "Length", base.DEC),
}

local field_list = {}
for _, f in pairs(F) do field_list[#field_list + 1] = f end
spsec.fields = field_list

local E = {
    length     = ProtoExpert.new("spsec.length.invalid", "Invalid length for this message type",
                                 expert.group.MALFORMED, expert.severity.ERROR),
    unknown    = ProtoExpert.new("spsec.unknown", "Reserved/unknown control plane message",
                                 expert.group.UNDECODED, expert.severity.WARN),
    reserved   = ProtoExpert.new("spsec.reserved.unexpected", "Reserved field has an unexpected value",
                                 expert.group.PROTOCOL, expert.severity.WARN),
    pad_heur   = ProtoExpert.new("spsec.padding.heuristic",
                                 "Data, tag and padding split inferred from trailing FFh bytes",
                                 expert.group.ASSUMPTION, expert.severity.NOTE),
    pad_invalid = ProtoExpert.new("spsec.padding.invalid", "Padding count does not fit the frame",
                                  expert.group.MALFORMED, expert.severity.ERROR),
    pad_not_ff = ProtoExpert.new("spsec.padding.not_ff", "Padding bytes are not FFh",
                                 expert.group.PROTOCOL, expert.severity.WARN),
    pad_excess = ProtoExpert.new("spsec.padding.excess",
                                 "Frame longer than the next valid CAN FD length needs",
                                 expert.group.PROTOCOL, expert.severity.NOTE),
    too_long   = ProtoExpert.new("spsec.payload.too_long", "Data plane payload longer than 48 bytes",
                                 expert.group.PROTOCOL, expert.severity.ERROR),
    data_len   = ProtoExpert.new("spsec.payload.unexpected_length", "Unexpected payload length",
                                 expert.group.PROTOCOL, expert.severity.WARN),
    ks_seed    = ProtoExpert.new("spsec.key_selector.seed_refused",
                                 "Seed Key session: allowed by SPsec201/302, refused by this participant (ADR 0009)",
                                 expert.group.COMMENTS_GROUP, expert.severity.NOTE),
    ks_reserved = ProtoExpert.new("spsec.key_selector.reserved", "Reserved key selector",
                                  expert.group.PROTOCOL, expert.severity.WARN),
    dct        = ProtoExpert.new("spsec.session.dct",
                                 "Device Claim Token session: zero key, not confidential",
                                 expert.group.SECURITY, expert.severity.NOTE),
    pid_reserved = ProtoExpert.new("spsec.pid.reserved", "Participant ID field reserved (00h)",
                                   expert.group.PROTOCOL, expert.severity.WARN),
}
local expert_list = {}
for _, e in pairs(E) do expert_list[#expert_list + 1] = e end
spsec.experts = expert_list

---------------------------------------------------------------------------
-- Preferences
---------------------------------------------------------------------------

spsec.prefs.dp_ranges_std = Pref.string("Data plane 11-bit CAN IDs", "",
    "Comma separated 11-bit CAN IDs or ranges (e.g. 0x180-0x1FF,0x281) whose CAN FD frames "
    .. "are SPsec data plane frames (payload, FFh padding, Security Stamp). Empty: none.")
spsec.prefs.dp_ranges_ext = Pref.string("Data plane 29-bit CAN IDs", "",
    "Comma separated 29-bit CAN IDs or ranges for SPsec data plane frames (J1939 FD). "
    .. "Control plane IDs (bit 25 = 1, bit 24 = 0) always take precedence. Empty: none.")
spsec.prefs.auth_only = Pref.bool("Data plane payload is not encrypted (auth-only mode)", false,
    "Set when every participant runs in authentication-only mode (SPsec302 §2.9). "
    .. "Then Sync Time (tim, cor), Heartbeat (FFFFh) and AppData payloads are shown as plaintext. "
    .. "Default: encrypted, as this participant sends them.")
spsec.prefs.heur_loose = Pref.bool("Heuristic: also claim unknown or malformed control plane frames", false,
    "By default the heuristic claims only extended frames with a known (priority, message type, "
    .. "S/D, length) combination. Set to also claim every frame with bit 25 = 1 and bit 24 = 0.")

local dp_cache = { std = { raw = nil, list = {} }, ext = { raw = nil, list = {} } }

local function parse_ranges(s, max)
    local list = {}
    for tok in string.gmatch(s or "", "[^,%s]+") do
        local a, b = string.match(tok, "^([^-]+)-([^-]+)$")
        local lo, hi
        if a then
            lo, hi = tonumber(a), tonumber(b)
        else
            lo = tonumber(tok)
            hi = lo
        end
        if lo and hi and lo <= hi and lo >= 0 and hi <= max then
            list[#list + 1] = { lo, hi }
        end
    end
    return list
end

local function dp_ranges(xtd)
    local key = xtd and "ext" or "std"
    local raw = xtd and spsec.prefs.dp_ranges_ext or spsec.prefs.dp_ranges_std
    local c = dp_cache[key]
    if c.raw ~= raw then
        c.raw = raw
        c.list = parse_ranges(raw, xtd and 0x1FFFFFFF or 0x7FF)
    end
    return c.list
end

local function in_dp_range(id, xtd)
    for _, r in ipairs(dp_ranges(xtd)) do
        if id >= r[1] and id <= r[2] then return true end
    end
    return false
end

---------------------------------------------------------------------------
-- Message table (§6, §7)
---------------------------------------------------------------------------

-- Key "priority:mt:sd". svc: meaning of bits 23-16 ("ff" reserved FFh,
-- "cnt" shared counter LSB, "state" status register, a number an extended
-- priority). len: exact data length, "seg" (segment with FFh padding behind
-- the tag) or "stamp" (data, FFh padding, Security Stamp).
local MSGS = {
    ["7:0:1"] = { name = "Client Hello Request", role = ROLE_REQ, svc = "ff", body = "hello_c", len = 20 },
    ["7:0:0"] = { name = "Server Hello Response", role = ROLE_RESP, svc = "ff", body = "hello_s", len = 16 },
    ["7:1:1"] = { name = "Client Finished Request", role = ROLE_REQ, svc = "cnt", body = "tag", len = 8 },
    ["7:1:0"] = { name = "Server Finished Response", role = ROLE_RESP, svc = "cnt", body = "tag", len = 8 },
    ["7:2:1"] = { name = "Client Read Initiate Request", role = ROLE_REQ, svc = "cnt", body = "init", len = 16,
                  ct = "reg | FFFFFFh | len (receive buffer)" },
    ["7:2:0"] = { name = "Server Read Initiate Response", role = ROLE_RESP, svc = "cnt", body = "init", len = 16,
                  ct = "reg | err | FFFFh | len (register length)" },
    ["7:3:1"] = { name = "Client Read Segment Request", role = ROLE_REQ, svc = "cnt", body = "tag", len = 8 },
    ["7:3:0"] = { name = "Server Read Segment Response", role = ROLE_RESP, svc = "cnt", body = "seg", len = "seg" },
    ["7:4:1"] = { name = "Client Write Initiate Request", role = ROLE_REQ, svc = "cnt", body = "init", len = 16,
                  ct = "reg | FFFFFFh | len (to write)" },
    ["7:4:0"] = { name = "Server Write Initiate Response", role = ROLE_RESP, svc = "cnt", body = "init", len = 16,
                  ct = "reg | err | FFFFh | len (accepted)" },
    ["7:5:1"] = { name = "Client Write Segment Request", role = ROLE_REQ, svc = "cnt", body = "seg", len = "seg" },
    ["7:5:0"] = { name = "Server Write Segment Response", role = ROLE_RESP, svc = "cnt", body = "init", len = 12,
                  ct = "err | FFFFFFh" },
    ["7:6:1"] = { name = "Client Terminate Request", role = ROLE_REQ, svc = "cnt", body = "tag", len = 8 },
    ["7:6:0"] = { name = "Server Terminate Response", role = ROLE_RESP, svc = "cnt", body = "tag", len = 8 },
    ["2:8:0"] = { name = "Client Parameter Authentication Request", role = ROLE_REQ, svc = "ff",
                  body = "auth_req", len = 16 },
    ["1:8:1"] = { name = "Server Parameter Authentication Response", role = ROLE_RESP, svc = 0x23,
                  body = "auth_resp", len = 24 },
    ["0:9:0"] = { name = "Sync Time Broadcast", role = ROLE_BCAST, svc = 0x21, body = "sync",
                  len = "stamp", data_len = 10 },
    ["4:10:0"] = { name = "Secure Heartbeat Broadcast", role = ROLE_BCAST, svc = "state", body = "hb",
                   len = "stamp", data_len = 2 },
    ["6:12:0"] = { name = "Internal SPsec Event", role = ROLE_EVENT, svc = "state", body = "event", len = 5 },
}

-- Split a 29-bit CAN ID into its control plane fields (Figure 4).
local function split_id(id)
    return {
        prio = (id >> 26) & 0x7,
        svc = (id >> 16) & 0xFF,
        mt = (id >> 8) & 0xFF,
        sd = (id >> 7) & 0x1,
        pid = id & 0x7F,
    }
end

-- §1.1, Figure 4: control plane frames use 29-bit IDs, bit 25 = 1, bit 24 = 0.
local function is_control_plane(id, xtd)
    return xtd and ((id >> 24) & 0x3) == 0x2
end

-- Returns the descriptor, or nil and the reason the frame is reserved/unknown.
local function classify(f)
    local d = MSGS[string.format("%d:%d:%d", f.prio, f.mt, f.sd)]
    if not d then
        if cpmt_names[f.mt] == nil or cpmt_names[f.mt] == "Reserved" then
            return nil, string.format("reserved message type %d", f.mt)
        end
        return nil, string.format("%s with priority %d and S/D %d is not defined",
                                  cpmt_names[f.mt], f.prio, f.sd)
    end
    if d.svc == "ff" and f.svc ~= 0xFF then
        return nil, string.format("%s with bits 23-16 = %02Xh (must be FFh)", d.name, f.svc)
    end
    if type(d.svc) == "number" and f.svc ~= d.svc then
        return nil, string.format("%s with extended priority %02Xh (must be %02Xh)", d.name, f.svc, d.svc)
    end
    return d
end

-- Priority each defined message type uses (§6 priority list). A frame with a
-- defined type at its own priority but other details wrong (a Hello whose
-- bits 23-16 are not FFh, a Sync with S/D = 1 as drafts before v1.41 sent it)
-- is SPsec and is claimed as reserved/unknown even by the strict heuristic.
local MT_PRIO = {
    [0] = { [7] = true }, [1] = { [7] = true }, [2] = { [7] = true }, [3] = { [7] = true },
    [4] = { [7] = true }, [5] = { [7] = true }, [6] = { [7] = true },
    [8] = { [1] = true, [2] = true }, [9] = { [0] = true }, [10] = { [4] = true },
    [12] = { [6] = true },
}

local function defined_type_at_own_priority(f)
    local p = MT_PRIO[f.mt]
    return p ~= nil and p[f.prio] == true
end

---------------------------------------------------------------------------
-- Length checks shared by the heuristic and the dissector
---------------------------------------------------------------------------

-- Data plane layout (§2.9; participant session_appdata.c): data | FFh padding
-- | ts/padding word (LE: bits 0-11 timestamp LSBs, bits 12-15 padding count)
-- | 64 bit tag. Returns a table with d (data length), p, ts and the checks.
local function stamp_check(tvb)
    local L = tvb:len()
    local r = { L = L, valid_len = PREV_VALID[L] ~= nil }
    if L < STAMP_LEN then
        r.ok = false
        return r
    end
    local w = tvb(L - STAMP_LEN, 2):le_uint()
    r.ts = w & 0x0FFF
    r.p = w >> 12
    r.d = L - STAMP_LEN - r.p
    r.fits = r.d >= 0
    r.max_ok = r.fits and r.d <= DP_MAX_PAYLOAD
    r.pad_ff = true
    if r.fits then
        for i = r.d, r.d + r.p - 1 do
            if tvb(i, 1):uint() ~= 0xFF then r.pad_ff = false break end
        end
    end
    r.minimal = r.fits and next_valid(r.d + STAMP_LEN) == L
    r.ok = r.valid_len and r.fits and r.max_ok and r.pad_ff
    return r
end

local function length_ok(desc, tvb)
    if type(desc.len) == "number" then
        return tvb:len() == desc.len
    elseif desc.len == "seg" then
        return PREV_VALID[tvb:len()] ~= nil
    else
        local r = stamp_check(tvb)
        return r.ok and r.d == desc.data_len
    end
end

---------------------------------------------------------------------------
-- Session tracking: key selector of the last Client Hello per Participant
---------------------------------------------------------------------------

local hellos = {}

function spsec.init()
    hellos = {}
end

local function remember_hello(pid, fnum, ks)
    local l = hellos[pid]
    if not l then l = {}; hellos[pid] = l end
    if #l == 0 or l[#l].fnum < fnum then
        l[#l + 1] = { fnum = fnum, ks = ks }
    end
end

local function find_hello(pid, fnum)
    local l = hellos[pid]
    if not l then return nil end
    for i = #l, 1, -1 do
        if l[i].fnum <= fnum then return l[i] end
    end
    return nil
end

---------------------------------------------------------------------------
-- CAN ID access
---------------------------------------------------------------------------

local fe_can_id = Field.new("can.id")
local fe_can_xtd = Field.new("can.flags.xtd")

local function get_can_id()
    local ids = { fe_can_id() }
    if #ids == 0 then return nil end
    local id = ids[#ids].value
    local xs = { fe_can_xtd() }
    local xtd = (#xs > 0 and xs[#xs].value) and true or false
    return id, xtd
end

---------------------------------------------------------------------------
-- Body dissectors
---------------------------------------------------------------------------

local function check_reserved(root, range, expect_byte)
    local item = root:add(F.reserved, range)
    for i = 0, range:len() - 1 do
        if range(i, 1):uint() ~= expect_byte then
            item:add_proto_expert_info(E.reserved,
                string.format("Reserved bytes should be %02Xh", expect_byte))
            break
        end
    end
    return item
end

local function bad_length(root, tvb, expected)
    root:add_tvb_expert_info(E.length, tvb(), string.format("Length %d, expected %s", tvb:len(), expected))
end

-- Read/Write Segment (§6.2.4, §6.3.3): data | tag | FFh padding. The data
-- length is only known to the session (from the encrypted Initiate), so the
-- padding is inferred: the participant pads to the next valid CAN FD length
-- (participant_channel_can.c next_canfd_dlc), hence at most L - prev - 1
-- bytes, where prev is the valid length below L. Trailing FFh within that
-- bound are taken as padding; this is wrong when the tag itself ends in FFh
-- (about 1 frame in 256).
local function dissect_segment(tvb, pinfo, root, info)
    local L = tvb:len()
    local prev = PREV_VALID[L]
    if not prev then
        bad_length(root, tvb, "a valid CAN FD length 12-64")
        if L > TAG_LEN then
            root:add(F.ciphertext, tvb(0, L - TAG_LEN))
            root:add(F.auth_tag, tvb(L - TAG_LEN, TAG_LEN))
        end
        return
    end
    local max_pad = L - prev - 1
    local p = 0
    while p < max_pad and tvb(L - 1 - p, 1):uint() == 0xFF do p = p + 1 end
    local d = L - TAG_LEN - p
    root:add(F.ciphertext, tvb(0, d)):append_text(" (register data, encrypted)")
    root:add(F.data_len, d):set_generated()
    root:add(F.auth_tag, tvb(d, TAG_LEN))
    local pc
    if p > 0 then
        root:add(F.padding_bytes, tvb(d + TAG_LEN, p))
        pc = root:add(F.padding_count, tvb(d + TAG_LEN, p), p)
    else
        pc = root:add(F.padding_count, p)
    end
    pc:set_generated()
    pc:add_proto_expert_info(E.pad_heur, string.format(
        "Padding inferred from trailing FFh (at most %d for a %d byte frame); "
        .. "misplaced if the tag ends in FFh", max_pad, L))
    info[#info + 1] = string.format("%d B data", d)
    if p > 0 then info[#info + 1] = string.format("%d B padding", p) end
end

-- Data plane style frames: Sync Time, Secure Heartbeat and AppData (§2.9).
-- body_fn(range, item) decodes the plaintext payload when the auth-only
-- preference is set; otherwise the payload is shown as ciphertext.
local function dissect_stamp(tvb, pinfo, root, info, expect_d, body_fn, ct_label)
    local r = stamp_check(tvb)
    local L = r.L
    if L < STAMP_LEN then
        bad_length(root, tvb, "at least 10 (Security Stamp)")
        return r
    end
    if not r.valid_len then
        bad_length(root, tvb, "a valid CAN FD length 12-64")
    end
    local stamp_off = L - STAMP_LEN
    local d, p = r.d, r.p
    if not r.fits then
        root:add_tvb_expert_info(E.pad_invalid, tvb(stamp_off, 2), string.format(
            "Padding count %d larger than the %d bytes before the stamp", p, stamp_off))
        d, p = stamp_off, 0
        r.d = d
    end
    if d > 0 then
        local range = tvb(0, d)
        if spsec.prefs.auth_only then
            local item = root:add(F.payload, range)
            if body_fn then body_fn(range, item) end
        else
            local item = root:add(F.ciphertext, range)
            if ct_label then item:append_text(" (" .. ct_label .. ")") end
        end
    end
    local dl = root:add(F.data_len, d)
    dl:set_generated()
    if r.fits and d > DP_MAX_PAYLOAD then
        dl:add_proto_expert_info(E.too_long, string.format("%d bytes, at most 48 (§1.2)", d))
    end
    if expect_d and d ~= expect_d then
        dl:add_proto_expert_info(E.data_len, string.format("%d bytes, expected %d", d, expect_d))
    end
    if p > 0 then
        local pb = root:add(F.padding_bytes, tvb(d, p))
        if not r.pad_ff then pb:add_proto_expert_info(E.pad_not_ff) end
    end
    local st = root:add(F.sec_stamp, tvb(stamp_off, STAMP_LEN))
    st:add(F.timestamp_lsbs, tvb(stamp_off, 2), r.ts)
    st:add(F.padding_count, tvb(stamp_off, 2), r.p)
    st:add(F.auth_tag, tvb(stamp_off + 2, TAG_LEN))
    if r.valid_len and r.fits and not r.minimal then
        st:add_proto_expert_info(E.pad_excess, string.format(
            "%d B data need a %d byte frame", d, next_valid(d + STAMP_LEN) or 0))
    end
    info[#info + 1] = string.format("ts LSBs 0x%03X", r.ts)
    if p > 0 then info[#info + 1] = string.format("%d B padding", p) end
    return r
end

local function add_status(parent, field, value)
    local item = parent:add(field, value)
    item:set_generated()
    item:add(F.state, value & 0x0F):set_generated()
    item:add(F.alert, (value >> 7) & 1):set_generated()
    item:append_text(string.format(" (%s%s)", name_of(state_names, value & 0x0F),
                                   ((value & 0x80) ~= 0) and ", alert" or ""))
    return item
end

-- §7.1 Figure 24: dat (32 bits, LE) | reg (8 bits), plaintext.
local function dissect_event(tvb, pinfo, root, info)
    if tvb:len() ~= 5 then
        bad_length(root, tvb, "5 (§7.1)")
        if tvb:len() < 5 then return end
    end
    local reg = tvb(4, 1):uint()
    local dat = tvb(0, 4):le_uint()
    local ditem = root:add_le(F.event_data, tvb(0, 4))
    root:add(F.event_reg, tvb(4, 1))
    local txt = string.format("%02Xh %s = 0x%08X", reg, name_of(register_names, reg, "Unknown register"), dat)
    if reg == 0x50 then
        add_status(ditem, F.event_state, dat & 0xFF)
        txt = txt .. " (" .. name_of(state_names, dat & 0x0F) .. (((dat & 0x80) ~= 0) and ", alert)" or ")")
    elseif reg == 0x51 then
        ditem:add(F.event_code, dat & 0xFFFF):set_generated()
        txt = txt .. " (" .. name_of(event_code_names, dat & 0xFFFF, "unknown event") .. ")"
    elseif (reg == 0x42 or reg == 0x43) and dat == 0xFFFFFFFF then
        ditem:append_text(" (no key set)")
    end
    info[#info + 1] = txt
end

local function dissect_body(desc, tvb, pinfo, root, f, info)
    local L = tvb:len()
    local b = desc.body
    if type(desc.len) == "number" and L ~= desc.len and b ~= "event" then
        bad_length(root, tvb, tostring(desc.len))
        if L < desc.len then
            if L > 0 then root:add(F.ciphertext, tvb()):append_text(" (undecoded, too short)") end
            return
        end
    end
    if b == "hello_c" then
        -- §6.1.1 Figure 5: ks (8 bits) | FFFFFFh | rnd (128 bits)
        local ks = tvb(0, 1):uint()
        local ki = root:add(F.key_selector, tvb(0, 1))
        check_reserved(root, tvb(1, 3), 0xFF)
        root:add(F.random, tvb(4, 16))
        if ks == KS_SEED then
            ki:add_proto_expert_info(E.ks_seed)
        elseif ks == KS_DCT then
            ki:add_proto_expert_info(E.dct)
        elseif key_selector_names[ks] == nil or key_selector_names[ks] == "Reserved" then
            ki:add_proto_expert_info(E.ks_reserved)
        end
        if not pinfo.visited then remember_hello(f.pid, pinfo.number, ks) end
        info[#info + 1] = "ks " .. name_of(key_selector_names, ks)
    elseif b == "hello_s" then
        root:add(F.random, tvb(0, 16))
    elseif b == "tag" then
        root:add(F.auth_tag, tvb(0, TAG_LEN))
    elseif b == "init" then
        local n = L - TAG_LEN
        root:add(F.ciphertext, tvb(0, n)):append_text(" (encrypted: " .. desc.ct .. ")")
        root:add(F.auth_tag, tvb(n, TAG_LEN))
    elseif b == "seg" then
        dissect_segment(tvb, pinfo, root, info)
    elseif b == "auth_req" then
        root:add(F.random, tvb(0, 16))
    elseif b == "auth_resp" then
        -- §6.5.2 Figure 20: tim (64) | csalt (64) | tag (64), not encrypted
        root:add_le(F.timestamp, tvb(0, 8))
        root:add(F.csalt, tvb(8, 8))
        root:add(F.auth_tag, tvb(16, TAG_LEN))
        info[#info + 1] = "tim " .. tostring(tvb(0, 8):le_uint64())
    elseif b == "sync" then
        -- §6.6.1 Figure 21: tim (64) | cor (16) | stamp. The participant
        -- encrypts tim and cor like any data plane payload unless it runs in
        -- auth-only mode (session_loops_common.c participant_send_timesync_broadcast).
        dissect_stamp(tvb, pinfo, root, info, desc.data_len, function(range, item)
            if range:len() >= 10 then
                item:add_le(F.timestamp, range(0, 8))
                item:add_le(F.time_correction, range(8, 2))
                info[#info + 1] = "tim " .. tostring(range(0, 8):le_uint64())
            end
        end, "encrypted: tim | cor")
    elseif b == "hb" then
        -- §6.7.1 Figure 22: reserved FFFFh | stamp; encrypted by the
        -- participant unless auth-only (session_heartbeat.c).
        dissect_stamp(tvb, pinfo, root, info, desc.data_len, function(range, item)
            check_reserved(item, range, 0xFF)
        end, "encrypted: reserved FFFFh")
    elseif b == "event" then
        dissect_event(tvb, pinfo, root, info)
    end
end

---------------------------------------------------------------------------
-- Main dissection
---------------------------------------------------------------------------

local function add_id_tree(root, id, plane)
    local it = root:add(F.can_id, id)
    it:set_generated()
    it:add(F.plane, plane):set_generated()
    return it
end

local function dissect_control(tvb, pinfo, tree, id)
    local f = split_id(id)
    local desc, reason = classify(f)
    local name = desc and desc.name or "Reserved/unknown control plane message"
    local root = tree:add(spsec, tvb(), "SPsec, " .. name)
    local it = add_id_tree(root, id, 1)
    it:add(F.priority, f.prio):set_generated()
    it:add(F.service, f.svc):set_generated()
    if desc then
        if desc.svc == "cnt" then
            it:add(F.counter, f.svc):set_generated()
        elseif type(desc.svc) == "number" then
            it:add(F.ext_priority, f.svc):set_generated()
        elseif desc.svc == "state" then
            add_status(it, (desc.body == "hb") and F.hb_state or F.event_state, f.svc)
        end
    end
    it:add(F.cpmt, f.mt):set_generated()
    it:add(F.addressing, f.sd):set_generated()
    local pi = it:add(F.pid, f.pid)
    pi:set_generated()
    if desc and desc.body == "sync" and f.pid ~= 0 then
        pi:add_proto_expert_info(E.pid_reserved, "Sync Time Broadcast: pid field reserved, 00h (§6.6.1)")
    end
    root:add(F.role, desc and desc.role or ROLE_UNKNOWN):set_generated()
    root:add(F.msg_type, name):set_generated()

    local info = {}
    if desc then
        if desc.body ~= "sync" then info[#info + 1] = "pid " .. f.pid end
        if desc.svc == "cnt" then info[#info + 1] = string.format("cnt 0x%02X", f.svc) end
        if desc.svc == "state" then
            info[#info + 1] = "st " .. name_of(state_names, f.svc & 0x0F) .. (((f.svc & 0x80) ~= 0) and " (alert)" or "")
        end
        -- Session frames: link to the Client Hello that opened the session.
        if f.prio == 7 and desc.body ~= "hello_c" then
            local h = find_hello(f.pid, pinfo.number)
            if h then
                local si = root:add(F.session_ks, h.ks)
                si:set_generated()
                root:add(F.session_hello, h.fnum):set_generated()
                if h.ks == KS_DCT then si:add_proto_expert_info(E.dct) end
            end
        end
        dissect_body(desc, tvb, pinfo, root, f, info)
    else
        root:add_proto_expert_info(E.unknown, "Reserved/unknown control plane message: " .. reason)
        if tvb:len() > 0 then root:add(F.ciphertext, tvb()):append_text(" (undecoded)") end
        info[#info + 1] = reason
    end
    pinfo.cols.protocol = "SPsec"
    local text = name
    if #info > 0 then text = text .. ", " .. table.concat(info, ", ") end
    pinfo.cols.info = text
end

local function dissect_data_plane(tvb, pinfo, tree, id, xtd)
    local root = tree:add(spsec, tvb(), "SPsec, AppData")
    add_id_tree(root, id, 0)
    root:add(F.role, ROLE_DATA):set_generated()
    root:add(F.msg_type, "AppData"):set_generated()
    local info = { string.format(xtd and "id 0x%08X" or "id 0x%03X", id) }
    local r = dissect_stamp(tvb, pinfo, root, info, nil, nil, "encrypted payload")
    if r.d then table.insert(info, 2, string.format("%d B data", r.d)) end
    pinfo.cols.protocol = "SPsec"
    pinfo.cols.info = "AppData, " .. table.concat(info, ", ")
end

-- from_heur: claim only what is SPsec beyond reasonable doubt.
local function dissect(tvb, pinfo, tree, from_heur)
    local id, xtd = get_can_id()
    if not id then return 0 end
    if is_control_plane(id, xtd) then
        if from_heur and not spsec.prefs.heur_loose then
            local f = split_id(id)
            local desc = classify(f)
            if desc then
                if not length_ok(desc, tvb) then return 0 end
            elseif not defined_type_at_own_priority(f) then
                return 0
            end
        end
        dissect_control(tvb, pinfo, tree, id)
        return tvb:len()
    end
    if from_heur then
        if not in_dp_range(id, xtd) then return 0 end
        if not stamp_check(tvb).ok then return 0 end
    end
    dissect_data_plane(tvb, pinfo, tree, id, xtd)
    return tvb:len()
end

-- Decode As (can.subdissector): dissect whatever is handed over.
function spsec.dissector(tvb, pinfo, tree)
    return dissect(tvb, pinfo, tree, false)
end

local function heuristic(tvb, pinfo, tree)
    return dissect(tvb, pinfo, tree, true) > 0
end

pcall(function()
    DissectorTable.get("can.subdissector"):add_for_decode_as(spsec)
end)
spsec:register_heuristic("can", heuristic)
