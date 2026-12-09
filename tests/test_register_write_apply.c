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

/** @file test_register_write_apply.c
 * @brief Unit tests for apply_key(), apply_salt(), apply_key_id() functions. */

#include "spsec_common.h"
#include "participant.h"
#include "timer.h"
#include "spsec_errors.h"
#include "spsec_registers.h"
#include "keys.h"
#include "nvol_storage.h"
#include "../spsec_participant/register_write_internal.h"

#include <stdint.h>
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

// Remove the test's scratch data directory.
static void cleanup_data_dir(const char *cmd_ptr) {
  int rc = system(cmd_ptr);
  (void)rc;
}

static int init_test_participant(Participant *p_ptr) {
  memset(p_ptr, 0, sizeof(*p_ptr));
  if (timer_init(&p_ptr->timer, 8) != 0) {
    fprintf(stderr, "timer_init failed\n");
    return 1;
  }
  return 0;
}

// Tear down a test Participant.
static void destroy_test_participant(Participant *p_ptr) {
  timer_destroy(&p_ptr->timer);
}

/** Encodes a 32-bit key_id as little-endian bytes. */
static void encode_key_id_le(uint32_t key_id, uint8_t data_ptr[4]) {
  data_ptr[0] = (uint8_t)(key_id & 0xFF);
  data_ptr[1] = (uint8_t)((key_id >> 8) & 0xFF);
  data_ptr[2] = (uint8_t)((key_id >> 16) & 0xFF);
  data_ptr[3] = (uint8_t)((key_id >> 24) & 0xFF);
}

/** Frees all keys and salts allocated in the participant. */
static void cleanup_participant_keys(Participant *p_ptr) {
  for (int i = 0; i < 4; i++) {
    if (p_ptr->comm_keys.spsec_keys[i] != NULL) {
      spseckey_free(p_ptr->comm_keys.spsec_keys[i]);
      p_ptr->comm_keys.spsec_keys[i] = NULL;
    }
    if (p_ptr->comm_keys.spsec_salt[i] != NULL) {
      spsecsalt_free(p_ptr->comm_keys.spsec_salt[i]);
      p_ptr->comm_keys.spsec_salt[i] = NULL;
    }
  }
}

int main(void) {
  configure_logging("CRITICAL");
  const char *data_dir = "/tmp/spsec_test_write_apply";
  char cmd[128];
  snprintf(cmd, sizeof(cmd), "rm -rf %s", data_dir);
  cleanup_data_dir(cmd);
  nvol_storage_init(data_dir, true);

  Participant p;
  if (init_test_participant(&p) != 0)
    return 1;

  uint8_t key[KEY_LEN], salt[SALT_LEN], id[4];
  memset(key, 0xA5, sizeof(key));
  memset(salt, 0x5A, sizeof(salt));

  // Case 1: apply_key and apply_salt only stage the material (SPsec302 v1.42
  // §2.3.1): nothing is stored or active before the Key ID write.
  {
    CHECK(apply_key(&p, 3, key) == SPSEC_SUCCESS, "Case 1: apply_key returns SPSEC_SUCCESS");
    CHECK(p.comm_keys.spsec_keys[3] == NULL, "Case 1: no key slot before the Key ID");
    CHECK(p.session.key_set_written[3] == 0x01, "Case 1: key recorded for this session");
    CHECK(apply_salt(&p, 3, salt) == SPSEC_SUCCESS, "Case 1: apply_salt returns SPSEC_SUCCESS");
    CHECK(p.comm_keys.spsec_salt[3] == NULL, "Case 1: no salt slot before the Key ID");
    CHECK(p.session.key_set_written[3] == 0x03, "Case 1: key and salt recorded");
  }

  // Case 2: every key index 1-3 stages; other indexes are rejected.
  {
    CHECK(apply_key(&p, 1, key) == SPSEC_SUCCESS, "Case 2: Provisioning key staged");
    CHECK(apply_key(&p, 0, key) == SPSEC_ERROR_INVALID_ARGUMENT,
          "Case 2: index 0 (Device Claim Token) rejected");
    CHECK(apply_key(&p, 4, key) == SPSEC_ERROR_INVALID_ARGUMENT, "Case 2: index 4 rejected");
    memset(p.session.key_set_written, 0, sizeof(p.session.key_set_written));
    apply_key(&p, 3, key);
    apply_salt(&p, 3, salt);
  }

  // Case 5: apply_key_id with the wrong length.
  {
    CHECK(apply_key_id(&p, 3, id, 3) == SPSEC_ERROR_INVALID_ARGUMENT,
          "Case 5: wrong data_len returns SPSEC_ERROR_INVALID_ARGUMENT");
  }

  // Case 6: Key ID 0 and FFFFFFFFh are not valid IDs.
  {
    encode_key_id_le(0, id);
    CHECK(apply_key_id(&p, 3, id, 4) == SPSEC_ERROR_KEY_INVALID_ID,
          "Case 6: key_id 0 returns SPSEC_ERROR_KEY_INVALID_ID");
    encode_key_id_le(0xFFFFFFFF, id);
    CHECK(apply_key_id(&p, 3, id, 4) == SPSEC_ERROR_KEY_INVALID_ID,
          "Case 6: key_id FFFFFFFFh returns SPSEC_ERROR_KEY_INVALID_ID");
  }

  // Case 7: a valid Key ID after key and salt stores and activates the set.
  {
    encode_key_id_le(0x12345678, id);
    CHECK(apply_key_id(&p, 3, id, 4) == SPSEC_SUCCESS, "Case 7: returns SPSEC_SUCCESS");
    CHECK(p.comm_keys.spsec_keys[3] != NULL && p.comm_keys.spsec_keys[3]->key_id == 0x12345678,
          "Case 7: key_id stored");
    CHECK(memcmp(p.comm_keys.spsec_keys[3]->key, key, KEY_LEN) == 0, "Case 7: key material stored");
    CHECK(memcmp(spsecsalt_get_salt(p.comm_keys.spsec_salt[3]), salt, SALT_LEN) == 0,
          "Case 7: salt stored");
    CHECK(p.session.key_set_written[3] == 0, "Case 7: staging flags cleared");
    CHECK(nvol_storage_exists("keys/seed_key"), "Case 7: key persisted");
  }

  // Case 8: a Key ID without key and salt in this session is 0Ah, nothing changes.
  {
    encode_key_id_le(0x0BADBEEF, id);
    CHECK(apply_key_id(&p, 3, id, 4) == SPSEC_ERROR_KEY_SET_INCOMPLETE,
          "Case 8: returns SPSEC_ERROR_KEY_SET_INCOMPLETE");
    CHECK(p.comm_keys.spsec_keys[3]->key_id == 0x12345678, "Case 8: key_id unchanged");
    apply_key(&p, 3, key);
    CHECK(apply_key_id(&p, 3, id, 4) == SPSEC_ERROR_KEY_SET_INCOMPLETE,
          "Case 8: key without salt: still 0Ah");
  }

  // Case 9: rewriting the set replaces key, salt and Key ID together.
  {
    uint8_t key2[KEY_LEN], salt2[SALT_LEN];
    memset(key2, 0x3C, sizeof(key2));
    memset(salt2, 0x77, sizeof(salt2));
    apply_key(&p, 3, key2);
    apply_salt(&p, 3, salt2);
    encode_key_id_le(0x22223333, id);
    CHECK(apply_key_id(&p, 3, id, 4) == SPSEC_SUCCESS, "Case 9: rewrite succeeds");
    CHECK(p.comm_keys.spsec_keys[3]->key[0] == 0x3C && p.comm_keys.spsec_keys[3]->key_id == 0x22223333 &&
              memcmp(spsecsalt_get_salt(p.comm_keys.spsec_salt[3]), salt2, SALT_LEN) == 0,
          "Case 9: key, salt and Key ID replaced together");
  }

  cleanup_participant_keys(&p);
  destroy_test_participant(&p);
  nvol_storage_cleanup();
  cleanup_data_dir(cmd);

  if (g_failures) {
    fprintf(stderr, "\n%d register_write_apply check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All register_write_apply checks passed.\n");
  return 0;
}
