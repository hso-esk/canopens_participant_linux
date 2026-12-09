/*
 * Copyright (c) 2026
 *
 * Hochschule Offenburg, University of Applied Sciences
 * Institute for reliable Embedded Systems
 * and Communications Electronic (ivESK)
 *
 * This file is licensed as described in the "LICENSE" file
 * included within the root folder of this work.
 */

/** @file test_spsec_part1_rules.c
 * @brief SPsec201 v1.38 / SPsec302 v1.44 rules: one timestamp per transmission, also after a clock step; Warning. */

#include "../spsec_participant/session_loops_internal.h"
#include "crypto.h"
#include "keys.h"
#include "messages.h"
#include "participant.h"
#include "participant_keys.h"
#include "spsec_common.h"
#include "utils_bytes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s\n", msg);                                    \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

typedef struct {
  uint32_t address;
  uint8_t timestamp[8];
  uint8_t padding;
  uint8_t ct[64];
  size_t ct_len;
  uint8_t tag[AUTH_TAG_SIZE];
} Captured;

#define MAX_FRAMES 64
static Captured g_frames[MAX_FRAMES];
static int g_nframes;

signed char __wrap_participant_channel_send_spapp_data(SPsecCommChannel *channel_ptr,
                                                       SPsecAppData *msg_ptr) {
  (void)channel_ptr;
  if (g_nframes < MAX_FRAMES) {
    Captured *c = &g_frames[g_nframes++];
    c->address = msg_ptr->address;
    memcpy(c->timestamp, msg_ptr->timestamp, 8);
    c->padding = msg_ptr->padding_size;
    c->ct_len = msg_ptr->secure_data_len;
    memcpy(c->ct, msg_ptr->secure_data_ptr, c->ct_len);
    memcpy(c->tag, msg_ptr->auth_tag_ptr, AUTH_TAG_SIZE);
  }
  return 0;
}

static void init_node(Participant *p, uint8_t pid) {
  memset(p, 0, sizeof(*p));
  p->participant_id = pid;
  p->crypto_algorithm = CRYPTO_ALGO_AES_GCM;
  p->ts_validity_bits = SPSEC_TS_VALIDITY_BITS_DEFAULT;
  crypto_handler_init(&p->crypto_handler);
  crypto_handler_select_algorithm(&p->crypto_handler, p->crypto_algorithm);
  communication_keys_init(&p->comm_keys);
  timer_init(&p->timer, 8);
  uint8_t seed[KEY_LEN];
  for (int i = 0; i < KEY_LEN; i++)
    seed[i] = (uint8_t)(0x30 + i);
  p->comm_keys.spsec_keys[3] = spseckey_new(0x44444444, seed);
  uint8_t salt[SALT_LEN];
  for (int i = 0; i < SALT_LEN; i++)
    salt[i] = (uint8_t)(0xB0 + i);
  p->comm_keys.spsec_salt[3] = (SPsecSalt *)malloc(sizeof(SPsecSalt));
  spsecsalt_init(p->comm_keys.spsec_salt[3], salt);
  uint8_t csalt[CSALT_LEN] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
  communication_keys_set_csalt(&p->comm_keys, csalt);
  p->timesync.is_synchronized = true;
  p->timesync.last_successful = timer_get_current_time_us(&p->timer);
  p->state_info.state = SPSEC_STATE_SECURE;
}

static void destroy_node(Participant *p) {
  timer_destroy(&p->timer);
  communication_keys_destroy(&p->comm_keys);
  crypto_handler_destroy(&p->crypto_handler);  // as participant_destroy() does
}

static void send_pdo(Participant *p, uint32_t address, uint8_t fill) {
  uint8_t data[8];
  memset(data, fill, sizeof(data));
  AppData *ad = appdata_new(address, data, sizeof(data));
  participant_handle_secure_message(p, ad);
  appdata_free(ad);
}

// Rebuild the received form of a captured frame (12-bit timestamp + padding
// trailer, as on the wire), optionally with a corrupted tag.
static SPsecAppData *to_rx(const Captured *c, bool corrupt) {
  uint16_t hdr = (uint16_t)(((uint16_t)c->padding << 12) |
                            (((uint16_t)c->timestamp[0] |
                              ((uint16_t)c->timestamp[1] << 8)) & 0x0FFF));
  uint8_t trailer[8] = {(uint8_t)(hdr & 0xFF), (uint8_t)(hdr >> 8)};
  uint8_t tag[AUTH_TAG_SIZE];
  memcpy(tag, c->tag, AUTH_TAG_SIZE);
  if (corrupt)
    tag[0] ^= 0x01;
  return spsecappdata_new(c->address, (uint8_t *)c->ct, (uint32_t)c->ct_len,
                          c->padding, trailer, tag, AUTH_TAG_SIZE);
}

int main(void) {
  configure_logging("CRITICAL");

  Participant tx, rx;
  init_node(&tx, 7);
  init_node(&rx, 9);
  uint8_t now[8];
  timer_get_timestamp(&tx.timer, now);
  timer_set_timestamp(&rx.timer, now);

  // 1. SPsec201 §2.12.1: no two transmissions share a timestamp, also for
  //    interleaved CAN IDs (A, B, A, ...) within one tick.
  {
    g_nframes = 0;
    for (int i = 0; i < 12; i++)
      send_pdo(&tx, (i % 2) ? 0x281u : 0x181u, (uint8_t)i);
    CHECK(g_nframes == 12, "1: all frames captured");
    bool unique = true;
    for (int i = 0; i < g_nframes; i++)
      for (int j = i + 1; j < g_nframes; j++)
        if (memcmp(g_frames[i].timestamp, g_frames[j].timestamp, 8) == 0)
          unique = false;
    CHECK(unique, "1: every secured frame carries its own timestamp");
  }

  // 1b. SPsec302 v1.42 §1.2: the data plane payload shall not exceed 48 bytes.
  //     The padding bytes are FFh.
  {
    uint8_t big[64];
    memset(big, 0xA5, sizeof(big));
    g_nframes = 0;
    AppData *ad48 = appdata_new(0x181u, big, 48);
    signed char r48 = participant_handle_secure_message(&tx, ad48);
    appdata_free(ad48);
    CHECK(r48 == 0 && g_nframes == 1, "1b: 48 bytes are sent");
    AppData *ad49 = appdata_new(0x181u, big, 49);
    signed char r49 = participant_handle_secure_message(&tx, ad49);
    appdata_free(ad49);
    CHECK(r49 < 0 && g_nframes == 1, "1b: 49 bytes are refused, nothing sent");
    g_nframes = 0;
    AppData *ad11 = appdata_new(0x181u, big, 11);
    participant_handle_secure_message(&tx, ad11);
    appdata_free(ad11);
    // 11 bytes + 10 byte stamp = 21 -> 24 byte frame: 3 padding bytes
    CHECK(g_nframes == 1 && g_frames[0].padding == 3 && g_frames[0].ct_len == 14,
          "1b: 11 bytes plus 3 padding bytes");
  }

  // 2. A verified data-plane frame is recorded for the Warning hold decision.
  {
    g_nframes = 0;
    send_pdo(&tx, 0x181u, 0x5A);
    rx.warning_state.frame_authenticated = false;
    SPsecAppData *ad = to_rx(&g_frames[0], false);
    signed char r = participant_process_spsec_appdata(&rx, ad);
    spsecappdata_free(ad);
    // r reflects the forward to the host channel, which is not set up here.
    (void)r;
    CHECK(rx.warning_state.frame_authenticated, "2: authenticated frame recorded");
    CHECK(rx.state_info.state == SPSEC_STATE_SECURE, "2: state stays SECURE");
  }

  // 3. A data-plane authentication failure is a security event: Warning.
  {
    g_nframes = 0;
    send_pdo(&tx, 0x181u, 0x6B);
    rx.state_info.state = SPSEC_STATE_SECURE;
    SPsecAppData *ad = to_rx(&g_frames[0], true);
    signed char r = participant_process_spsec_appdata(&rx, ad);
    spsecappdata_free(ad);
    CHECK(r < 0, "3: corrupted frame rejected");
    CHECK(rx.state_info.state == SPSEC_STATE_WARNING, "3: SECURE -> WARNING");
    CHECK(rx.state_info.last_event == SPSEC_SDP_AUTH_FAILURE,
          "3: last event is SDP_AUTH_FAILURE (EE00h)");
    CHECK(rx.state_info.alert_flag, "3: alert flag set in WARNING");
    CHECK(!rx.warning_state.frame_authenticated,
          "3: hold window starts without authenticated frames");
  }

  // 4. A verified frame in WARNING is processed and recorded.
  {
    g_nframes = 0;
    send_pdo(&tx, 0x181u, 0x7C);
    SPsecAppData *ad = to_rx(&g_frames[0], false);
    signed char r = participant_process_spsec_appdata(&rx, ad);
    spsecappdata_free(ad);
    (void)r;
    CHECK(rx.state_info.state == SPSEC_STATE_WARNING, "4: state stays WARNING");
    CHECK(rx.warning_state.frame_authenticated,
          "4: authenticated frame recorded during the hold");
  }

  // 5. An unverifiable sync broadcast is SNC_REFR_AUTH_FAILURE: Warning.
  {
    rx.state_info.state = SPSEC_STATE_SECURE;
    rx.timesync.last_successful = timer_get_current_time_us(&rx.timer);
    uint8_t ct[10] = {0};
    uint8_t tag[AUTH_TAG_SIZE] = {0};
    uint8_t trailer[8] = {now[0], (uint8_t)(now[1] & 0x0F)};
    SPsecAppData *ad = spsecappdata_new(SPSEC_SYNC_BROADCAST_ID, ct,
                                        sizeof(ct), 0, trailer, tag, AUTH_TAG_SIZE);
    SPsecSyncTimeBroadcastMessage *m = spsecsynctimebroadcast_new(0);
    m->spsec_app_data_ptr = ad;
    participant_handle_timesync_broadcast(&rx, m);
    spsecsynctimebroadcast_free(m);
    CHECK(rx.state_info.state == SPSEC_STATE_WARNING,
          "5: unverifiable sync broadcast -> WARNING");
    CHECK(rx.state_info.last_event == SPSEC_SYNC_REFR_AUTH_FAILURE,
          "5: last event is SNC_REFR_AUTH_FAILURE (FE0Eh)");
  }

  // 6. Heartbeat loss is a security event: Warning with EFxxh.
  {
    rx.state_info.state = SPSEC_STATE_SECURE;
    rx.heartbeat.timing = SPSEC_HEARTBEAT_1S;
    rx.heartbeat.last_received[5] = 1; // heard long ago
    participant_check_heartbeat_timeouts(&rx);
    CHECK(rx.state_info.state == SPSEC_STATE_WARNING, "6: heartbeat loss -> WARNING");
    CHECK(rx.state_info.last_event == (SPSEC_SDP_HB_LOSS_BASE + 5),
          "6: last event is SDP_HB_LOSS for participant 5 (EF05h)");
  }

  // 7. DLL events are informational: 51h updated, no state change.
  {
    rx.state_info.state = SPSEC_STATE_SECURE;
    participant_report_security_event(&rx, SPSEC_DLL_RX_OVERRUN);
    CHECK(rx.state_info.state == SPSEC_STATE_SECURE,
          "7: DLL event does not drive WARNING");
    CHECK(rx.state_info.last_event == SPSEC_DLL_RX_OVERRUN, "7: 51h updated");
  }

  // 8. SPsec201 §2.12.1 across a clock step back (Sync broadcast or re-sync): no timestamp is used twice under one
  //    csalt. A small step waits, a large one drops the frame, a new csalt allows earlier timestamps again.
  {
    uint8_t ts[8];
    timer_get_timestamp(&tx.timer, ts);
    u64_to_bytes_le(bytes_to_u64_le(ts) + 100000u, ts);
    timer_set_timestamp(&tx.timer, ts);
    g_nframes = 0;
    send_pdo(&tx, 0x181u, 0x11);
    uint64_t first = bytes_to_u64_le(g_frames[0].timestamp);
    u64_to_bytes_le(first - 5u, ts); // 0.5 ms back
    timer_set_timestamp(&tx.timer, ts);
    send_pdo(&tx, 0x281u, 0x12);
    CHECK(g_nframes == 2 && bytes_to_u64_le(g_frames[1].timestamp) > first,
          "8: after a small step back the sender waits for a new timestamp");
    uint64_t highest = bytes_to_u64_le(g_frames[1].timestamp);
    u64_to_bytes_le(highest - 1000u, ts); // 100 ms back
    timer_set_timestamp(&tx.timer, ts);
    uint8_t data[8] = {0x13};
    AppData *ad = appdata_new(0x181u, data, sizeof(data));
    signed char r = participant_handle_secure_message(&tx, ad);
    appdata_free(ad);
    CHECK(r < 0 && g_nframes == 2, "8: after a large step back the frame is dropped");
    uint8_t csalt2[CSALT_LEN] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28};
    communication_keys_set_csalt(&tx.comm_keys, csalt2);
    send_pdo(&tx, 0x181u, 0x14);
    CHECK(g_nframes == 3 && bytes_to_u64_le(g_frames[2].timestamp) < first,
          "8: a new csalt starts a new timestamp history");
  }

  destroy_node(&tx);
  destroy_node(&rx);

  if (g_failures) {
    fprintf(stderr, "\n%d spsec_part1_rules check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All spsec_part1_rules checks passed.\n");
  return 0;
}
