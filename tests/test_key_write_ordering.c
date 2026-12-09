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

/** @file test_key_write_ordering.c
 * @brief Key installation chain (SPsec201 v1.38 §2.4/§2.7, SPsec302 v1.44 §2.3.1). */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "keys.h"
#include "messages.h"
#include "nvol_storage.h"
#include "participant.h"
#include "register_operations.h"
#include "register_validation.h"
#include "../spsec_participant/register_write_internal.h"
#include "spsec_common.h"
#include "spsec_registers.h"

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

typedef struct {
  uint8_t key, salt, id;
} SetRegs;
static const SetRegs k_regs[4] = {
    {0, 0, 0},
    {SPSEC_REG_PROVISIONING_KEY, SPSEC_REG_PROVISIONING_KEY_SALT,
     SPSEC_REG_PROVISIONING_KEY_ID},
    {SPSEC_REG_INTEGRATOR_KEY, SPSEC_REG_INTEGRATOR_KEY_SALT,
     SPSEC_REG_INTEGRATOR_KEY_ID},
    {SPSEC_REG_SEED_KEY, SPSEC_REG_SEED_KEY_SALT, SPSEC_REG_SEED_KEY_ID},
};

static void open_session(Participant *p, uint8_t selector) {
  participant_end_session(p, SPSEC_NO_SEC_EVENT);
  p->session.auth_tag_data_ptr = authtagparticipantdata_new();
  p->session.auth_tag_data_ptr->key_selector[0] = selector;
  p->session.active = true;
  p->state_info.state = SPSEC_STATE_CONFIGURATION;
}

static spsec_ret_t write_reg(Participant *p, uint8_t reg, const uint8_t *data,
                             uint32_t len) {
  spsec_ret_t ret = register_check_access(p, reg, true);
  if (ret != SPSEC_SUCCESS)
    return ret;
  uint8_t idx = register_key_set_index(reg);
  uint8_t buf[KEY_LEN];
  memcpy(buf, data, len);
  if (reg == k_regs[idx].key)
    return apply_key(p, idx, buf);
  if (reg == k_regs[idx].salt)
    return apply_salt(p, idx, buf);
  return apply_key_id(p, idx, buf, len);
}

// Full installation sequence of one key set; returns the first error.
static spsec_ret_t install_set(Participant *p, uint8_t idx, uint8_t fill,
                               uint32_t key_id) {
  uint8_t key[KEY_LEN], salt[SALT_LEN], id[4];
  memset(key, fill, sizeof(key));
  memset(salt, (uint8_t)(fill ^ 0x5A), sizeof(salt));
  for (int i = 0; i < 4; i++)
    id[i] = (uint8_t)(key_id >> (8 * i));
  spsec_ret_t ret;
  if ((ret = write_reg(p, k_regs[idx].key, key, KEY_LEN)) != SPSEC_SUCCESS)
    return ret;
  if ((ret = write_reg(p, k_regs[idx].salt, salt, SALT_LEN)) != SPSEC_SUCCESS)
    return ret;
  return write_reg(p, k_regs[idx].id, id, 4);
}

int main(void) {
  configure_logging("CRITICAL");
  char dir[] = "/tmp/spsec_keychain_XXXXXX";
  if (!mkdtemp(dir))
    return 1;
  nvol_storage_init(dir, true);

  Participant p;
  memset(&p, 0, sizeof(p));
  timer_init(&p.timer, 8);
  communication_keys_init(&p.comm_keys);

  // 1. Uncommissioned: only the Device Claim Token session may install the
  //    Provisioning Key set; the Integrator set needs a Provisioning session.
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(install_set(&p, 1, 0x11, 0x1001) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Provisioning set refused outside a Device Claim Token session");
  open_session(&p, KEY_SELECTOR_ZERO);
  CHECK(install_set(&p, 2, 0x22, 0x2001) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Integrator set refused in a Device Claim Token session");
  CHECK(install_set(&p, 1, 0x11, 0x1001) == SPSEC_SUCCESS,
        "Provisioning set installed in a Device Claim Token session");
  CHECK(p.comm_keys.spsec_keys[1] && p.comm_keys.spsec_keys[1]->key_id == 0x1001,
        "Provisioning Key ID stored");

  // 2. The Provisioning set is write-once: a later session cannot change it,
  //    not even by invalidating its Key ID first.
  open_session(&p, KEY_SELECTOR_ZERO);
  uint8_t ff[4] = {0xFF, 0xFF, 0xFF, 0xFF};
  CHECK(write_reg(&p, SPSEC_REG_PROVISIONING_KEY_ID, ff, 4) == SPSEC_ERROR_KEY_ALREADY_SET,
        "Provisioning Key ID cannot be invalidated once set");
  CHECK(install_set(&p, 1, 0x12, 0x1002) == SPSEC_ERROR_KEY_ALREADY_SET,
        "Provisioning set cannot be overwritten (08h)");
  CHECK(p.comm_keys.spsec_keys[1]->key[0] == 0x11, "Provisioning Key unchanged");

  // 3. Integrator set: once, in a Provisioning session.
  open_session(&p, KEY_SELECTOR_PROVISIONING);
  CHECK(install_set(&p, 2, 0x22, 0x2001) == SPSEC_SUCCESS,
        "Integrator set installed in a Provisioning session");
  open_session(&p, KEY_SELECTOR_PROVISIONING);
  CHECK(install_set(&p, 2, 0x23, 0x2002) == SPSEC_ERROR_KEY_ALREADY_SET,
        "Integrator set cannot be overwritten");
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(install_set(&p, 2, 0x23, 0x2002) == SPSEC_ERROR_KEY_ALREADY_SET,
        "Integrator set cannot be overwritten in an Integrator session either");
  CHECK(p.comm_keys.spsec_keys[2]->key[0] == 0x22 &&
            p.comm_keys.spsec_keys[2]->key_id == 0x2001,
        "Integrator Key and ID unchanged");

  // 4. Seed set: Integrator session only, rewritable (paper v3.1 policy).
  open_session(&p, KEY_SELECTOR_ZERO);
  CHECK(install_set(&p, 3, 0x33, 0x3001) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Seed set refused in a Device Claim Token session");
  open_session(&p, KEY_SELECTOR_SEED);
  CHECK(install_set(&p, 3, 0x33, 0x3001) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Seed set refused in a Seed Key session");
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(install_set(&p, 3, 0x33, 0x3001) == SPSEC_SUCCESS,
        "Seed set installed in an Integrator session");
  open_session(&p, KEY_SELECTOR_PROVISIONING);
  CHECK(install_set(&p, 3, 0x34, 0x3002) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Seed set refused in a Provisioning session");
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(install_set(&p, 3, 0x34, 0x3002) == SPSEC_SUCCESS,
        "Seed set rotated in an Integrator session");
  CHECK(p.comm_keys.spsec_keys[3]->key[0] == 0x34 &&
            p.comm_keys.spsec_keys[3]->key_id == 0x3002,
        "rotated Seed Key and ID stored");

  // 5. Key ID before key and salt in the same session: 09h.
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  uint8_t id[4] = {0x05, 0x30, 0, 0};
  spsec_ret_t ret = write_reg(&p, SPSEC_REG_SEED_KEY_ID, id, 4);
  CHECK(ret == SPSEC_ERROR_KEY_SET_INCOMPLETE, "Key ID alone rejected");
  CHECK(register_session_error_code(ret, true) == SPSEC_SESS_ERR_KEY_SET_INCOMPLETE,
        "reported as 09h");
  uint8_t key[KEY_LEN];
  memset(key, 0x35, sizeof(key));
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY, key, KEY_LEN) == SPSEC_SUCCESS, "seed key written");
  CHECK(p.comm_keys.spsec_keys[3]->key[0] == 0x34 && p.comm_keys.spsec_keys[3]->key_id == 0x3002,
        "a staged key changes nothing before the Key ID write");
  uint8_t ffid[4] = {0xFF, 0xFF, 0xFF, 0xFF};
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY_ID, ffid, 4) == SPSEC_ERROR_KEY_INVALID_ID,
        "Key ID FFFFFFFFh is not a valid ID");
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY_ID, id, 4) == SPSEC_ERROR_KEY_SET_INCOMPLETE,
        "Key ID after key but before salt rejected");
  uint8_t salt5[SALT_LEN];
  memset(salt5, 0x36, sizeof(salt5));
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY_SALT, salt5, SALT_LEN) == SPSEC_SUCCESS, "seed salt written");
  CHECK(p.comm_keys.spsec_keys[3]->key[0] == 0x34, "key and salt still staged before the Key ID");
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY_ID, id, 4) == SPSEC_SUCCESS, "Key ID completes the set");
  CHECK(p.comm_keys.spsec_keys[3]->key[0] == 0x35 && p.comm_keys.spsec_keys[3]->key_id == 0x3005 &&
            p.comm_keys.spsec_salt[3]->salt[0] == 0x36,
        "key, salt and Key ID stored together at the Key ID write");
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY_ID, id, 4) == SPSEC_ERROR_KEY_SET_INCOMPLETE,
        "a second Key ID without a new key and salt is rejected");

  // 6. Key ID 0 is reserved.
  uint8_t zero[4] = {0};
  CHECK(write_reg(&p, SPSEC_REG_SEED_KEY_ID, zero, 4) == SPSEC_ERROR_KEY_INVALID_ID,
        "Key ID 0 rejected");

  // 7. A Seed Key session cannot be opened (ADR 0008, test_session_handshake);
  //    the access rules still hold for the selector: Key IDs are readable.
  open_session(&p, KEY_SELECTOR_SEED);
  CHECK(register_check_access(&p, SPSEC_REG_SEED_KEY_ID, false) == SPSEC_SUCCESS,
        "Key IDs readable whatever the session key");

  participant_end_session(&p, SPSEC_NO_SEC_EVENT);
  communication_keys_destroy(&p.comm_keys);
  timer_destroy(&p.timer);
  nvol_storage_cleanup();
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  if (system(cmd) != 0)
    fprintf(stderr, "cleanup failed\n");

  if (g_failures) {
    fprintf(stderr, "\n%d key_write_ordering check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All key_write_ordering checks passed.\n");
  return 0;
}
