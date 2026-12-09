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

// libFuzzer target: a CAN frame (format as in fuzz_can_frame) into the SECURE loop of PID 120, covering its free paths.
// Linked with -Wl,--wrap=participant_channel_receive (frames come from the fuzzer); replies go to a closed channel.

#include "../../spsec_participant/session_loops_internal.h"
#include "crypto.h"
#include "keys.h"
#include "messages.h"
#include "participant.h"
#include "participant_keys.h"
#include "register_read.h"
#include "spsec_common.h"
#include "spsec_protocol_can.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static SPsecMessage *g_next;

SPsecMessage *__wrap_participant_channel_receive(SPsecCommChannel *channel_ptr, int timeout) {
  (void)channel_ptr;
  (void)timeout;
  SPsecMessage *msg_ptr = g_next;
  g_next = NULL;
  return msg_ptr;
}

static void init_node(Participant *p, uint8_t pid) {
  memset(p, 0, sizeof(*p));
  p->participant_id = pid;
  p->crypto_algorithm = CRYPTO_ALGO_AES_GCM;
  p->ts_validity_bits = SPSEC_TS_VALIDITY_BITS_DEFAULT;
  p->secure_channel.channel.socket = -1;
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

// What participant_destroy() frees, without the channels and storage this
// node does not open.
static void destroy_node(Participant *p) {
  register_read_xfer_reset(p);
  timer_destroy(&p->timer);
  communication_keys_destroy(&p->comm_keys);
  crypto_handler_destroy(&p->crypto_handler);
  free(p->timesync.last_random_ptr);
  authtagparticipantdata_free(p->session.auth_tag_data_ptr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int configured;
  if (!configured) {
    configure_logging("CRITICAL");
    configured = 1;
  }
  if (size < 5)
    return 0;
  CanFrame frame;
  memset(&frame, 0, sizeof(frame));
  frame.can_id = ((uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
                  (uint32_t)data[3] << 24) & 0x1FFFFFFFu;
  size_t n = size - 5 < sizeof(frame.data) ? size - 5 : sizeof(frame.data);
  frame.len = data[4] <= n ? data[4] : (uint8_t)n;
  memcpy(frame.data, data + 5, n);
  uint32_t base_id = frame.can_id;
  g_next = can_protocol_parse_received_frame(base_id, (uint8_t *)&base_id, &frame);
  if (!g_next)
    return 0;
  // A fresh participant per input: a frame may start a session or change the
  // state, and whatever it allocates must be gone once the node is destroyed.
  Participant p;
  init_node(&p, 120);
  process_secure_messages(&p, SECURE_RX_TIMEOUT_MS);
  spsecmessage_dispose(g_next); // not taken (e.g. the loop stopped early)
  g_next = NULL;
  destroy_node(&p);
  return 0;
}
