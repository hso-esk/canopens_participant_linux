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

/** @file test_kat_spsec302.c
 * @brief SPsec302 v1.44 known-answer tests (§6.5.2, §4.5, §1.4/§2.9, §6.1.4). */

#include "kat/spsec302_kat.h"
#include "keys.h"
#include "messages.h"
#include "participant.h"
#include "participant_channel.h"
#include "participant_keys.h"
#include "participant_timesync.h"
#include "register_operations.h"
#include "spsec_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s (line %d)\n", msg, __LINE__);               \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

static uint8_t g_sf_tag[AUTH_TAG_SIZE];
static uint32_t g_sf_address;
static int g_sf_sent;

signed char __wrap_participant_channel_send_server_finished(
    SPsecCommChannel *channel_ptr, SPsecServerFinishedMessage *msg_ptr) {
  (void)channel_ptr;
  memcpy(g_sf_tag, msg_ptr->auth_tag, AUTH_TAG_SIZE);
  g_sf_address = msg_ptr->address;
  g_sf_sent++;
  return 0;
}

static void init_participant(Participant *p) {
  memset(p, 0, sizeof(*p));
  p->crypto_algorithm = CRYPTO_ALGO_AES_GCM;
  crypto_handler_init(&p->crypto_handler);
  crypto_handler_select_algorithm(&p->crypto_handler, p->crypto_algorithm);
  communication_keys_init(&p->comm_keys);
  p->comm_keys.spsec_keys[3] = spseckey_new(0x3001, KAT_SEED_KEY);
  p->comm_keys.spsec_salt[3] = spsecsalt_new(KAT_SEED_SALT);
  communication_keys_set_csalt(&p->comm_keys, KAT_CSALT);
}

static void teardown(Participant *p) {
  communication_keys_destroy(&p->comm_keys);
  crypto_handler_destroy(&p->crypto_handler);
}

static void test_param_auth(void) {
  Participant p;
  init_participant(&p);
  uint8_t tag[AUTH_TAG_SIZE];
  CHECK(param_auth_compute_tag(&p, KAT_PA_RND, KAT_PA_TIM, KAT_CSALT, KAT_PA_PID,
                               tag) == SPSEC_SUCCESS,
        "parameter authentication tag computed");
  CHECK(memcmp(tag, KAT_PA_TAG, AUTH_TAG_SIZE) == 0,
        "parameter authentication tag matches §6.5.2 vector");
  teardown(&p);
}

static void test_comm_keys(void) {
  uint8_t key[KEY_LEN];
  CHECK(comm_key_derive(KAT_SEED_KEY, KAT_CSALT, KAT_EPOCH_WRAP, key) == 0 &&
            memcmp(key, KAT_COMM_KEY_WRAP, KEY_LEN) == 0,
        "Communication Key for epoch 2^40-1 (keys of epoch 0) matches");
  CHECK(comm_key_derive(KAT_SEED_KEY, KAT_CSALT, KAT_EPOCH_MID, key) == 0 &&
            memcmp(key, KAT_COMM_KEY_MID, KEY_LEN) == 0,
        "Communication Key for a mid epoch matches");

  // communication_keys_update() picks the same key for epoch 0.
  Participant p;
  init_participant(&p);
  uint8_t ts[8] = {1, 0, 0, 0, 0, 0, 0, 0};
  CHECK(communication_keys_update(&p.comm_keys, ts) == 0, "keys for timestamp 1");
  CHECK(!p.comm_keys.use_odd_key &&
            memcmp(p.comm_keys.even_key, KAT_COMM_KEY_WRAP, KEY_LEN) == 0,
        "timestamp 1 uses the even key derived at epoch 2^40-1");
  teardown(&p);
}

static void test_data_frame(void) {
  Participant p;
  init_participant(&p);
  uint8_t ts[8];
  for (int i = 0; i < 8; i++)
    ts[i] = (uint8_t)(KAT_DF_TS >> (8 * i));

  uint16_t stamp = (uint16_t)((KAT_DF_PADDING << 12) | (KAT_DF_TS & 0x0FFF));
  uint8_t trailer[8] = {(uint8_t)stamp, (uint8_t)(stamp >> 8)};
  SPsecAppData *msg_ptr =
      spsecappdata_new(KAT_DF_CAN_ID, (uint8_t *)KAT_DF_SECURE, sizeof(KAT_DF_SECURE),
                       0, trailer, (uint8_t *)KAT_DF_TAG, AUTH_TAG_SIZE);
  CHECK(msg_ptr != NULL, "data frame allocated");

  uint8_t *plain = NULL;
  size_t plain_len = 0;
  spsec_ret_t ret = participant_decrypt_spsec_appdata(
      &p, msg_ptr, ts, p.comm_keys.even_key, &plain, &plain_len);
  CHECK(ret == SPSEC_SUCCESS, "padded data frame vector verifies");
  CHECK(plain_len == sizeof(KAT_DF_DATA) &&
            memcmp(plain, KAT_DF_DATA, sizeof(KAT_DF_DATA)) == 0,
        "data frame plaintext matches");
  free(plain);
  spsecappdata_free(msg_ptr);
  teardown(&p);
}

static void test_server_finished(void) {
  Participant p;
  init_participant(&p);
  ConfigurationSessionAuthTagData *a = authtagparticipantdata_new();
  a->key_selector[0] = KAT_SF_KS;
  a->key_selector[1] = a->key_selector[2] = a->key_selector[3] = 0xFF;
  memcpy(a->cli_random, KAT_SF_CLI_RND, RANDOM_SIZE);
  memcpy(a->srv_random, KAT_SF_SRV_RND, RANDOM_SIZE);
  memcpy(a->cli_auth_tag, KAT_SF_CLI_TAG, AUTH_TAG_SIZE);
  a->spsec_salt_ptr = spsecsalt_new(KAT_PROV_SALT);
  p.session.auth_tag_data_ptr = a;
  memcpy(p.session.key, KAT_SF_SESSION_KEY, KEY_LEN);
  p.session.cnt = KAT_SF_CNT;

  g_sf_sent = 0;
  CHECK(participant_send_server_finished(&p, KAT_SF_PID) == SPSEC_SUCCESS,
        "ServerFinished built");
  CHECK(g_sf_sent == 1, "ServerFinished sent once");
  CHECK(memcmp(g_sf_tag, KAT_SF_TAG, AUTH_TAG_SIZE) == 0,
        "ServerFinished tag matches §6.1.4 vector");

  spsecsalt_free(a->spsec_salt_ptr);
  a->spsec_salt_ptr = NULL;
  participant_end_session(&p, SPSEC_NO_SEC_EVENT);
  teardown(&p);
}

int main(void) {
  configure_logging("CRITICAL");
  test_param_auth();
  test_comm_keys();
  test_data_frame();
  test_server_finished();
  if (g_failures) {
    fprintf(stderr, "\n%d SPsec302 KAT check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All SPsec302 KAT checks passed.\n");
  return 0;
}
