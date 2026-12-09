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

/** @file test_bystander_drop.c
 * @brief SECURE drops other participants' session messages without leaking heap (mallinfo2). */

#include "../spsec_participant/session_loops_internal.h"
#include "crypto.h"
#include "keys.h"
#include "messages.h"
#include "participant.h"
#include "participant_keys.h"
#include "spsec_common.h"

#include <malloc.h>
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

#define OWN_PID 120
#define OTHER_PID 77
#define ROUNDS 200
#define ALLOWED_GROWTH 256 /* bytes: allocator bookkeeping, not per message */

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
  crypto_handler_destroy(&p->crypto_handler);
}

/* One foreign session message as the CAN layer delivers it. */
static SPsecMessage *foreign(int kind, uint32_t cnt) {
  static const uint8_t random[RANDOM_SIZE] = {1, 2, 3, 4, 5, 6, 7, 8};
  uint8_t data[8] = {0xD2, 1, 2, 3, 4, 5, 6, 7};
  switch (kind) {
  case 0:
    return spsecmessage_new(MSGTYPE_CLIENT_HELLO, spsecclienthello_new(OTHER_PID, 1, random));
  case 1:
    return spsecmessage_new(MSGTYPE_CLIENT_FINISHED, spsecclientfinished_new(OTHER_PID, cnt));
  case 2:
    return spsecmessage_new(MSGTYPE_CLIENT_READ_INITIATE,
                            spsecreadinitiatemessage_new(OTHER_PID, cnt, 0xD3, 16));
  case 3:
    return spsecmessage_new(MSGTYPE_CLIENT_READ_SEGMENT, spsecreadsegmentrequest_new(OTHER_PID, cnt));
  case 4:
    return spsecmessage_new(MSGTYPE_CLIENT_WRITE_INITIATE,
                            spsecwriteinitiatemessage_new(OTHER_PID, cnt, 0xD2, sizeof(data)));
  case 5:
    return spsecmessage_new(MSGTYPE_CLIENT_WRITE_SEGMENT,
                            spsecwritesegmentrequest_new(OTHER_PID, cnt, data, sizeof(data)));
  default:
    return spsecmessage_new(MSGTYPE_CLIENT_TERMINATE, spsecsessionterminatemsg_new(OTHER_PID, cnt));
  }
}

static const char *const KIND_NAMES[] = {"client hello", "client finished", "read initiate", "read segment",
                                         "write initiate", "write segment", "terminate"};
#define KINDS (int)(sizeof(KIND_NAMES) / sizeof(KIND_NAMES[0]))

int main(void) {
  configure_logging("CRITICAL");
  Participant p;
  init_node(&p, OWN_PID);

  for (int kind = 0; kind < KINDS; kind++) {
    g_next = foreign(kind, 1); /* warm-up: first-use allocations stay */
    process_secure_messages(&p, SECURE_RX_TIMEOUT_MS);
    size_t before = mallinfo2().uordblks;
    for (uint32_t i = 0; i < ROUNDS; i++) {
      g_next = foreign(kind, i + 2);
      process_secure_messages(&p, SECURE_RX_TIMEOUT_MS);
    }
    size_t after = mallinfo2().uordblks;
    char msg[96];
    snprintf(msg, sizeof(msg), "%s: %zu bytes still allocated after %d foreign messages",
             KIND_NAMES[kind], after > before ? after - before : 0, ROUNDS);
    CHECK(after <= before + ALLOWED_GROWTH, msg);
    CHECK(p.state_info.state == SPSEC_STATE_SECURE, "the bystander stays SECURE");
  }

  destroy_node(&p);
  if (g_failures) {
    fprintf(stderr, "\n%d bystander_drop check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All bystander_drop checks passed.\n");
  return 0;
}
