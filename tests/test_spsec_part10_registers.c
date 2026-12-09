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

/** @file test_spsec_part10_registers.c
 * @brief SPsec302 v1.44 §2.3.5 registers 60h, 64h, 7Dh, 7Eh (write-only, power-cycle activation, resets). */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "keys.h"
#include "messages.h"
#include "nvol_storage.h"
#include "participant.h"
#include "participant_storage.h"
#include "register_operations.h"
#include "register_validation.h"
#include "register_write.h"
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

static void open_session(Participant *p, uint8_t selector) {
  participant_end_session(p, SPSEC_NO_SEC_EVENT);
  p->session.auth_tag_data_ptr = authtagparticipantdata_new();
  p->session.auth_tag_data_ptr->key_selector[0] = selector;
  p->session.active = true;
  p->state_info.state = SPSEC_STATE_CONFIGURATION;
}

// Access check plus apply, as a one-segment write.
static spsec_ret_t write_reg(Participant *p, uint8_t reg, const uint8_t *data,
                             uint8_t len) {
  spsec_ret_t ret = register_check_access(p, reg, true);
  if (ret != SPSEC_SUCCESS)
    return ret;
  p->state_info.prepared_write_register = reg;
  uint8_t buf[8];
  memcpy(buf, data, len);
  SPsecClientWriteSegmentRequest req;
  memset(&req, 0, sizeof(req));
  req.data_ptr = buf;
  req.data_len = len;
  return register_apply_write_segment(p, &req);
}

static void le32(uint32_t v, uint8_t out[4]) {
  for (int i = 0; i < 4; i++)
    out[i] = (uint8_t)(v >> (8 * i));
}

int main(void) {
  configure_logging("CRITICAL");
  char dir[] = "/tmp/spsec_part10_XXXXXX";
  if (!mkdtemp(dir))
    return 1;
  nvol_storage_init(dir, true);

  Participant p;
  memset(&p, 0, sizeof(p));
  p.participant_id = 42;
  p.ts_validity_bits = 9;
  timer_init(&p.timer, 8);
  communication_keys_init(&p.comm_keys);

  // 60h: write-only, stored, running ID unchanged; 0 accepted (disables).
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(register_check_access(&p, SPSEC_REG_PARTICIPANT_ID, false) ==
            SPSEC_ERROR_REGISTER_WRITE_ONLY,
        "60h cannot be read");
  uint8_t pid = 77;
  CHECK(write_reg(&p, SPSEC_REG_PARTICIPANT_ID, &pid, 1) == SPSEC_SUCCESS, "60h written");
  CHECK(p.participant_id == 42, "running Participant ID unchanged until power cycle");
  uint8_t stored = 0;
  CHECK(nvol_storage_read_u8("config/participant_id", &stored) == 0 && stored == 77,
        "new Participant ID stored");
  pid = 0;
  CHECK(write_reg(&p, SPSEC_REG_PARTICIPANT_ID, &pid, 1) == SPSEC_SUCCESS,
        "60h = 0 accepted");
  pid = 128;
  CHECK(write_reg(&p, SPSEC_REG_PARTICIPANT_ID, &pid, 1) != SPSEC_SUCCESS, "60h = 128 rejected");
  {
    Participant q;
    memset(&q, 0, sizeof(q));
    q.participant_id = 42;
    communication_keys_init(&q.comm_keys);
    participant_storage_load_all(&q);
    CHECK(q.spsec_disabled, "stored Participant ID 0 disables SPsec at the next start");
    communication_keys_destroy(&q.comm_keys);
  }
  pid = 42;
  write_reg(&p, SPSEC_REG_PARTICIPANT_ID, &pid, 1);

  // 64h: read-only, reports the validity bits in use.
  CHECK(register_check_access(&p, SPSEC_REG_TIMESTAMP_VALIDITY_BITS, true) ==
            SPSEC_ERROR_REGISTER_READ_ONLY,
        "64h cannot be written");

  // 7Dh: magic only; reset pending until the transfer completes.
  uint8_t v[4];
  le32(0x12345678, v);
  CHECK(write_reg(&p, SPSEC_REG_DEVICE_RESET, v, 4) != SPSEC_SUCCESS, "7Dh wrong value rejected");
  CHECK(!p.state_info.device_reset_pending, "no reset on a wrong value");
  le32(SPSEC_DEVICE_RESET_VALUE, v);
  CHECK(write_reg(&p, SPSEC_REG_DEVICE_RESET, v, 4) == SPSEC_SUCCESS, "7Dh accepted");
  CHECK(p.state_info.device_reset_pending, "device reset pending");
  open_session(&p, KEY_SELECTOR_SEED);
  CHECK(write_reg(&p, SPSEC_REG_DEVICE_RESET, v, 4) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "7Dh refused in a Seed Key session");

  // 7Eh is not writable over the bus (paper v3.1 policy); the manufacturer flag erases all keys at next start.
  le32((uint32_t)SPSEC_RESET_UNCOMMISSIONED_VALUE, v);
  open_session(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(write_reg(&p, SPSEC_REG_RESET_UNCOMMISSIONED, v, 4) != SPSEC_SUCCESS,
        "7Eh refused in an Integrator session");
  uint8_t key[KEY_LEN], salt[SALT_LEN];
  memset(key, 0x11, sizeof(key));
  memset(salt, 0x22, sizeof(salt));
  nvol_storage_write_key("keys/provisioning_key", key);
  nvol_storage_write_salt("keys/provisioning_salt", salt);
  nvol_storage_write_key("keys/seed_key", key);
  open_session(&p, KEY_SELECTOR_PROVISIONING);
  CHECK(write_reg(&p, SPSEC_REG_RESET_UNCOMMISSIONED, v, 4) != SPSEC_SUCCESS,
        "7Eh refused in a Provisioning session");
  CHECK(write_reg(&p, SPSEC_REG_RESET_UNCOMMISSIONED, v, 4) ==
            SPSEC_ERROR_REGISTER_READ_ONLY,
        "7Eh reported as write not allowed");
  open_session(&p, KEY_SELECTOR_ZERO);
  CHECK(write_reg(&p, SPSEC_REG_RESET_UNCOMMISSIONED, v, 4) != SPSEC_SUCCESS,
        "7Eh refused in a Device Claim Token session");
  CHECK(nvol_storage_write_u8("config/reset_uncommissioned", 1) == 0,
        "manufacturer procedure sets the reset flag");
  {
    Participant q;
    memset(&q, 0, sizeof(q));
    communication_keys_init(&q.comm_keys);
    participant_storage_load_all(&q);
    CHECK(q.comm_keys.spsec_keys[1] == NULL && q.comm_keys.spsec_keys[3] == NULL,
          "Provisioning and Seed keys erased at the next start");
    CHECK(!nvol_storage_exists("config/participant_id"), "configuration erased");
    uint8_t flag = 1;
    CHECK(nvol_storage_read_u8("config/reset_uncommissioned", &flag) == 0 && flag == 0,
          "reset flag cleared after it was applied");
    communication_keys_destroy(&q.comm_keys);
  }

  participant_end_session(&p, SPSEC_NO_SEC_EVENT);
  communication_keys_destroy(&p.comm_keys);
  timer_destroy(&p.timer);
  nvol_storage_cleanup();
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  if (system(cmd) != 0)
    fprintf(stderr, "cleanup failed\n");

  if (g_failures) {
    fprintf(stderr, "\n%d part10 register check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All part10 register checks passed.\n");
  return 0;
}
