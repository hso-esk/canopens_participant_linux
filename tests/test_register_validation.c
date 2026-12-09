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

/** @file test_register_validation.c
 * @brief Tests for register_is_key_set, register_validate_key_installation_sequence, register_check_access. */

/* A reserved selector (SPsec302 v1.44 §2.7): never addresses a key. */
#define KEY_SELECTOR_RESERVED_2 2
#include "spsec_common.h"
#include "register_validation.h"
#include "keys.h"
#include "messages.h"
#include "spsec_registers.h"
#include "spsec_errors.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s\n", msg);                                    \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

// Zero-init a Participant for register_validation tests - only comm_keys
// and session.auth_tag_data_ptr are touched.
static void init_test_participant(Participant *p_ptr) {
  memset(p_ptr, 0, sizeof(*p_ptr));
}

/* Test register_is_key_set */

static void test_register_is_key_set(void) {
  Participant p;
  init_test_participant(&p);
  uint8_t dummy_key[KEY_LEN];
  memset(dummy_key, 0x42, KEY_LEN);

  /* Case 1: NULL slot -> false */
  CHECK(register_is_key_set(&p, 1) == false,
        "register_is_key_set: NULL slot returns false");

  /* Case 2: non-NULL slot, key_id = SPSEC_KEY_ID_INVALID (0x00000000) -> false */
  SPsecKey *k_invalid_ptr = spseckey_new(SPSEC_KEY_ID_INVALID, dummy_key);
  CHECK(k_invalid_ptr != NULL, "spseckey_new with SPSEC_KEY_ID_INVALID");
  if (k_invalid_ptr) {
    p.comm_keys.spsec_keys[1] = k_invalid_ptr;
    CHECK(register_is_key_set(&p, 1) == false,
          "register_is_key_set: key_id=SPSEC_KEY_ID_INVALID returns false");
    spseckey_free(k_invalid_ptr);
    p.comm_keys.spsec_keys[1] = NULL; /* UAF prevention */
  }

  /* Case 3: non-NULL slot, key_id = SPSEC_KEY_ID_RESERVED (0xFFFFFFFF) -> false */
  SPsecKey *k_reserved_ptr = spseckey_new((uint32_t)SPSEC_KEY_ID_RESERVED, dummy_key);
  CHECK(k_reserved_ptr != NULL, "spseckey_new with SPSEC_KEY_ID_RESERVED");
  if (k_reserved_ptr) {
    p.comm_keys.spsec_keys[1] = k_reserved_ptr;
    CHECK(register_is_key_set(&p, 1) == false,
          "register_is_key_set: key_id=SPSEC_KEY_ID_RESERVED returns false");
    spseckey_free(k_reserved_ptr);
    p.comm_keys.spsec_keys[1] = NULL; /* UAF prevention */
  }

  /* Case 4: non-NULL slot, key_id = 0x12345678 -> true */
  SPsecKey *k_valid_ptr = spseckey_new(0x12345678u, dummy_key);
  CHECK(k_valid_ptr != NULL, "spseckey_new with valid key_id");
  if (k_valid_ptr) {
    p.comm_keys.spsec_keys[1] = k_valid_ptr;
    CHECK(register_is_key_set(&p, 1) == true,
          "register_is_key_set: key_id=0x12345678 returns true");
    spseckey_free(k_valid_ptr);
    p.comm_keys.spsec_keys[1] = NULL; /* UAF prevention */
  }
}

/* Test register_validate_key_installation_sequence */

static void set_selector(Participant *p_ptr, ConfigurationSessionAuthTagData *a_ptr,
                         uint8_t selector) {
  a_ptr->key_selector[0] = selector;
  p_ptr->session.auth_tag_data_ptr = a_ptr;
  memset(p_ptr->session.key_set_written, 0, sizeof(p_ptr->session.key_set_written));
}

// SPsec201 v1.38 §2.4.1 / SPsec302 v1.44 §2.3.1 installation chain; the full
// sequence is exercised in test_key_write_ordering.c.
static void test_register_validate_key_installation_sequence(void) {
  Participant p;
  init_test_participant(&p);
  ConfigurationSessionAuthTagData *a_ptr = authtagparticipantdata_new();
  uint8_t dummy_key[KEY_LEN];
  memset(dummy_key, 0x55, KEY_LEN);

  CHECK(register_validate_key_installation_sequence(&p, 0x99) == SPSEC_SUCCESS,
        "Unmapped register (0x99): returns SPSEC_SUCCESS");

  set_selector(&p, a_ptr, KEY_SELECTOR_ZERO);
  CHECK(register_validate_key_installation_sequence(&p, 0x21) == SPSEC_SUCCESS,
        "PROVISIONING_KEY unset: writable in a Device Claim Token session");
  CHECK(register_validate_key_installation_sequence(&p, 0x22) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "INTEGRATOR_KEY: not in a Device Claim Token session");
  CHECK(register_validate_key_installation_sequence(&p, 0x23) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "SEED_KEY: not in a Device Claim Token session");

  set_selector(&p, a_ptr, KEY_SELECTOR_PROVISIONING);
  CHECK(register_validate_key_installation_sequence(&p, 0x21) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "PROVISIONING_KEY: only in a Device Claim Token session");
  CHECK(register_validate_key_installation_sequence(&p, 0x22) == SPSEC_SUCCESS,
        "INTEGRATOR_KEY unset: writable in a Provisioning session");
  CHECK(register_validate_key_installation_sequence(&p, 0x23) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "SEED_KEY: refused in a Provisioning session (paper v3.1 policy)");
  CHECK(register_check_access(&p, SPSEC_REG_SEED_KEY, true) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "SEED_KEY write refused in a Provisioning session");
  CHECK(register_check_access(&p, SPSEC_REG_DEVICE_RESET, true) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Device Reset (7Dh) refused in a Provisioning session");
  CHECK(register_check_access(&p, SPSEC_REG_RESET_UNCOMMISSIONED, true) != SPSEC_SUCCESS,
        "7Eh refused in a Provisioning session");
  CHECK(register_check_access(&p, SPSEC_REG_MANUFACTURER_RESET, true) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "7Fh refused in a Provisioning session");
  CHECK(register_check_access(&p, SPSEC_REG_PARTICIPANT_ID, true) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "60h-7Dh configuration refused in a Provisioning session");

  set_selector(&p, a_ptr, KEY_SELECTOR_INTEGRATOR);
  CHECK(register_validate_key_installation_sequence(&p, 0x22) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "INTEGRATOR_KEY: not in an Integrator session");
  CHECK(register_validate_key_installation_sequence(&p, 0x43) == SPSEC_SUCCESS,
        "SEED_KEY_ID: writable in an Integrator session");
  CHECK(register_check_access(&p, SPSEC_REG_SEED_KEY, true) == SPSEC_SUCCESS,
        "SEED_KEY write accepted in an Integrator session");
  CHECK(register_check_access(&p, SPSEC_REG_MANUFACTURER_RESET, true) == SPSEC_SUCCESS,
        "7Fh accepted in an Integrator session");
  CHECK(register_check_access(&p, SPSEC_REG_RESET_UNCOMMISSIONED, true) != SPSEC_SUCCESS,
        "7Eh refused in an Integrator session");
  set_selector(&p, a_ptr, KEY_SELECTOR_ZERO);
  CHECK(register_check_access(&p, SPSEC_REG_RESET_UNCOMMISSIONED, true) != SPSEC_SUCCESS,
        "7Eh refused in a Device Claim Token session");
  set_selector(&p, a_ptr, KEY_SELECTOR_INTEGRATOR);

  /* Write-once: a key value from an earlier session locks key, salt and ID */
  p.comm_keys.spsec_keys[2] = spseckey_new((uint32_t)SPSEC_KEY_ID_RESERVED, dummy_key);
  set_selector(&p, a_ptr, KEY_SELECTOR_PROVISIONING);
  CHECK(register_validate_key_installation_sequence(&p, 0x22) == SPSEC_ERROR_KEY_ALREADY_SET,
        "INTEGRATOR_KEY set earlier: locked even with an erased Key ID");
  CHECK(register_validate_key_installation_sequence(&p, 0x42) == SPSEC_ERROR_KEY_ALREADY_SET,
        "INTEGRATOR_KEY_ID of a locked set cannot be rewritten");
  p.session.key_set_written[2] = 0x01;
  CHECK(register_validate_key_installation_sequence(&p, 0x32) == SPSEC_SUCCESS,
        "the session that wrote the key may complete its set");
  spseckey_free(p.comm_keys.spsec_keys[2]);
  p.comm_keys.spsec_keys[2] = NULL;

  p.session.auth_tag_data_ptr = NULL;
  authtagparticipantdata_free(a_ptr);
}

/* Test register_check_access */

static void test_register_check_access(void) {
  Participant p;
  init_test_participant(&p);

  /* Allocate ONE fixture at main start */
  ConfigurationSessionAuthTagData *fixture_ptr = authtagparticipantdata_new();
  CHECK(fixture_ptr != NULL, "authtagparticipantdata_new allocates fixture");
  if (!fixture_ptr) return;

  uint8_t dummy_key[KEY_LEN];
  memset(dummy_key, 0xAA, KEY_LEN);

  /* Helper to set p.session.auth_tag_data_ptr and run a check */
#define RUN_CHECK(reg, is_write, selector, expected, msg)                        \
  do {                                                                           \
    if (selector != 0xFF) {                                                      \
      fixture_ptr->key_selector[0] = selector;                                       \
      p.session.auth_tag_data_ptr = fixture_ptr;                                         \
    } else {                                                                     \
      p.session.auth_tag_data_ptr = NULL;                                            \
    }                                                                            \
    CHECK(register_check_access(&p, reg, is_write) == expected, msg);            \
  } while (0)

  /* READ PATH (is_write=false) */

  /* Read-only registers (0x20-0x2F range): must be SPSEC_ERROR_REGISTER_WRITE_ONLY */
  RUN_CHECK(0x20, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ 0x20 (in 0x20-0x2F range): SPSEC_ERROR_REGISTER_WRITE_ONLY");
  RUN_CHECK(0x2F, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ 0x2F (in 0x20-0x2F range): SPSEC_ERROR_REGISTER_WRITE_ONLY");
  /* 0x1F sits below the key range but is not in the Zero Key discovery
   * allow-list, so an unauthenticated session may not read it. */
  RUN_CHECK(0x1F, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "READ 0x1F (below 0x20, not in Zero Key allow-list): DENIED");
  /* Pre-shared salts 30h-3Fh: SPsec302 §2.3.2 gives each salt the "same
   * access type" as its key, and keys are never readable. */
  RUN_CHECK(0x30, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ 0x30 (salt range 30h-3Fh): SPSEC_ERROR_REGISTER_WRITE_ONLY");
  RUN_CHECK(0x3F, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ 0x3F (salt range upper bound): SPSEC_ERROR_REGISTER_WRITE_ONLY");

  /* Write-only config registers (reads rejected) */
  RUN_CHECK(SPSEC_REG_MANUFACTURER_RESET, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ MANUFACTURER_RESET (0x7F): SPSEC_ERROR_REGISTER_WRITE_ONLY");
  RUN_CHECK(SPSEC_REG_CODE_UPDATE_FILE, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ CODE_UPDATE_FILE (0x92): SPSEC_ERROR_REGISTER_WRITE_ONLY");

  // Zero Key reads are restricted to discovery registers.
  RUN_CHECK(SPSEC_REG_STATUS, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "READ STATUS (0x50) with Zero Key: DENIED");
  RUN_CHECK(SPSEC_REG_STATUS, false, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "READ STATUS (0x50) with Integrator Key: allowed");
  RUN_CHECK(SPSEC_REG_LAST_SECURITY_EVENT, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "READ LAST_SECURITY_EVENT (0x51) with Zero Key: DENIED");
  RUN_CHECK(SPSEC_REG_LAST_SECURITY_EVENT, false, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "READ LAST_SECURITY_EVENT (0x51) with Integrator Key: allowed");
  RUN_CHECK(SPSEC_REG_CORE_VERSION_INFO, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ CORE_VERSION_INFO (0x57) with Zero Key: allowed");
  RUN_CHECK(SPSEC_REG_MAPPING_VERSION_INFO, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ MAPPING_VERSION_INFO (0x59) with Zero Key: allowed");
  RUN_CHECK(SPSEC_REG_DEVICE_IDENTIFICATION, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ DEVICE_IDENTIFICATION (0x81) with Zero Key: allowed");
  RUN_CHECK(SPSEC_REG_MCU_SERIAL_NUMBER, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ MCU_SERIAL_NUMBER (0x82) with Zero Key: allowed");
  RUN_CHECK(SPSEC_REG_PROVISIONING_KEY_ID, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ PROVISIONING_KEY_ID (0x41) with Zero Key: allowed (SPsec201 §2.4)");
  RUN_CHECK(SPSEC_REG_INTEGRATOR_KEY_ID, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ INTEGRATOR_KEY_ID (0x42) with Zero Key: allowed");
  RUN_CHECK(SPSEC_REG_SEED_KEY_ID, false, KEY_SELECTOR_ZERO, SPSEC_SUCCESS,
            "READ SEED_KEY_ID (0x43) with Zero Key: allowed");

  /* Salts are never readable, by any selector - regression pin for the
   * deviation this test file previously documented as "current behavior". */
  RUN_CHECK(SPSEC_REG_PROVISIONING_KEY_SALT, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ PROVISIONING_KEY_SALT (0x31) with Zero Key: WRITE_ONLY");
  RUN_CHECK(SPSEC_REG_PROVISIONING_KEY_SALT, false, KEY_SELECTOR_INTEGRATOR, SPSEC_ERROR_REGISTER_WRITE_ONLY,
            "READ PROVISIONING_KEY_SALT (0x31) with Integrator Key: WRITE_ONLY");

  /* Registers outside the allow-list are readable with a real key, denied
   * with the Zero Key. 0x63 (sync role activation) is a config register. */
  RUN_CHECK(SPSEC_REG_SYNC_ROLE_ACTIVATION, false, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "READ SYNC_ROLE_ACTIVATION (0x63) with Integrator Key: allowed");
  RUN_CHECK(SPSEC_REG_SYNC_ROLE_ACTIVATION, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "READ SYNC_ROLE_ACTIVATION (0x63) with Zero Key: DENIED");

  /* Key, salt and Key ID write rules: see test_key_write_ordering.c. */

  /* Read-only registers (always reject writes) */
  const uint8_t read_only_regs[] = {
    SPSEC_REG_STATUS,
    SPSEC_REG_LAST_SECURITY_EVENT,
    SPSEC_REG_CORE_VERSION_INFO,
    SPSEC_REG_GENERIC_VERSION_INFO,
    SPSEC_REG_MAPPING_VERSION_INFO,
    SPSEC_REG_DEVICE_IDENTIFICATION,
    SPSEC_REG_MCU_SERIAL_NUMBER,
    SPSEC_REG_CODE_UPDATE_CAPABILITIES,
    SPSEC_REG_PUBLIC_AUTH_KEY
  };
  for (size_t i = 0; i < sizeof(read_only_regs); i++) {
    char msg[128];
    snprintf(msg, sizeof(msg), "WRITE read-only 0x%02x with ZERO: SPSEC_ERROR_REGISTER_READ_ONLY",
             read_only_regs[i]);
    RUN_CHECK(read_only_regs[i], true, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_READ_ONLY, msg);
    snprintf(msg, sizeof(msg), "WRITE read-only 0x%02x with PROVISIONING: SPSEC_ERROR_REGISTER_READ_ONLY",
             read_only_regs[i]);
    RUN_CHECK(read_only_regs[i], true, KEY_SELECTOR_PROVISIONING, SPSEC_ERROR_REGISTER_READ_ONLY, msg);
  }

  /* Settings & Configuration registers (Rule 2: strictly INTEGRATOR only) */

  /* CODE_UPDATE_FILE (0x92) */
  RUN_CHECK(SPSEC_REG_CODE_UPDATE_FILE, true, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "WRITE CODE_UPDATE_FILE (0x92) with INTEGRATOR: SPSEC_SUCCESS");
  RUN_CHECK(SPSEC_REG_CODE_UPDATE_FILE, true, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE CODE_UPDATE_FILE (0x92) with ZERO: DENIED");
  RUN_CHECK(SPSEC_REG_CODE_UPDATE_FILE, true, KEY_SELECTOR_RESERVED_2, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE CODE_UPDATE_FILE (0x92) with SESSION: DENIED");
  RUN_CHECK(SPSEC_REG_CODE_UPDATE_FILE, true, KEY_SELECTOR_PROVISIONING, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE CODE_UPDATE_FILE (0x92) with PROVISIONING: DENIED");

  /* CAN_FD_BIT_RATE (0x7B) */
  RUN_CHECK(SPSEC_REG_CAN_FD_BIT_RATE, true, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "WRITE CAN_FD_BIT_RATE (0x7B) with INTEGRATOR: SPSEC_SUCCESS");
  RUN_CHECK(SPSEC_REG_CAN_FD_BIT_RATE, true, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE CAN_FD_BIT_RATE (0x7B) with ZERO: DENIED");
  RUN_CHECK(SPSEC_REG_CAN_FD_BIT_RATE, true, KEY_SELECTOR_RESERVED_2, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE CAN_FD_BIT_RATE (0x7B) with SESSION: DENIED");
  RUN_CHECK(SPSEC_REG_CAN_FD_BIT_RATE, true, KEY_SELECTOR_PROVISIONING, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE CAN_FD_BIT_RATE (0x7B) with PROVISIONING: DENIED");

  /* MANUFACTURER_RESET (0x7F): requires INTEGRATOR */
  RUN_CHECK(SPSEC_REG_MANUFACTURER_RESET, true, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "WRITE MANUFACTURER_RESET (0x7F) with INTEGRATOR: SPSEC_SUCCESS");
  RUN_CHECK(SPSEC_REG_MANUFACTURER_RESET, true, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE MANUFACTURER_RESET (0x7F) with ZERO: DENIED");
  RUN_CHECK(SPSEC_REG_MANUFACTURER_RESET, true, KEY_SELECTOR_PROVISIONING, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE MANUFACTURER_RESET (0x7F) with PROVISIONING: DENIED");

  /* Configuration registers (Rule 2: strictly INTEGRATOR only) */
  const uint8_t config_regs[] = {
    SPSEC_REG_PARTICIPANT_ID,
    SPSEC_REG_SECURE_HEARTBEAT_TIMING,
    SPSEC_REG_SYNC_ROLE_ACTIVATION
  };
  for (size_t i = 0; i < sizeof(config_regs); i++) {
    char msg[128];
    snprintf(msg, sizeof(msg), "WRITE config 0x%02x with ZERO: DENIED", config_regs[i]);
    RUN_CHECK(config_regs[i], true, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED, msg);
    snprintf(msg, sizeof(msg), "WRITE config 0x%02x with PROVISIONING: DENIED", config_regs[i]);
    RUN_CHECK(config_regs[i], true, KEY_SELECTOR_PROVISIONING, SPSEC_ERROR_REGISTER_ACCESS_DENIED, msg);
    snprintf(msg, sizeof(msg), "WRITE config 0x%02x with SESSION: DENIED", config_regs[i]);
    RUN_CHECK(config_regs[i], true, KEY_SELECTOR_RESERVED_2, SPSEC_ERROR_REGISTER_ACCESS_DENIED, msg);
    snprintf(msg, sizeof(msg), "WRITE config 0x%02x with INTEGRATOR: SPSEC_SUCCESS", config_regs[i]);
    RUN_CHECK(config_regs[i], true, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS, msg);
  }

  /* NULL auth_tag_data_ptr (default selector = KEY_SELECTOR_ZERO) */

  /* PARTICIPANT_ID write -> SPSEC_ERROR_REGISTER_ACCESS_DENIED
   * (because NULL is treated as KEY_SELECTOR_ZERO) */
  RUN_CHECK(SPSEC_REG_PARTICIPANT_ID, true, 0xFF, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "WRITE PARTICIPANT_ID with NULL auth_tag_data_ptr: DENIED (treated as ZERO)");

  /* Invalid register (not in any case) */
  RUN_CHECK(0xEE, true, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_INVALID,
            "WRITE invalid register 0xEE: SPSEC_ERROR_REGISTER_INVALID");
  RUN_CHECK(0xEE, false, KEY_SELECTOR_ZERO, SPSEC_ERROR_REGISTER_ACCESS_DENIED,
            "READ 0xEE with Zero Key: DENIED (not in the discovery allow-list)");
  RUN_CHECK(0xEE, false, KEY_SELECTOR_INTEGRATOR, SPSEC_SUCCESS,
            "READ 0xEE with Integrator Key: allowed (manufacturer-specific range)");


  /* Free fixture ONCE at end */
  authtagparticipantdata_free(fixture_ptr);
  fixture_ptr = NULL;
  p.session.auth_tag_data_ptr = NULL;
}

/* Main */

// SPsec302 v1.42 (24-10-2026) error codes reported in Read/Write Initiate responses.
static void test_session_error_codes(void) {
  CHECK(register_session_error_code(SPSEC_SUCCESS, false) == 0x00, "err 00h on success");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_INVALID, false) == 0x02,
        "unknown register -> 02h");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_INVALID_LENGTH, false) == 0x03,
        "read: buffer too small -> 03h");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_INVALID_LENGTH, true) == 0x04,
        "write: too large -> 04h");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_WRITE_ONLY, false) == 0x06,
        "read of write-only register -> 06h");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_READ_ONLY, true) == 0x07,
        "write of read-only register -> 07h");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_ACCESS_DENIED, true) == 0x08,
        "wrong session key -> 08h");
  CHECK(register_session_error_code(SPSEC_ERROR_KEY_ALREADY_SET, true) == 0x09,
        "write-once key already set -> 09h");
  CHECK(register_session_error_code(SPSEC_ERROR_REGISTER_LENGTH_TOO_SMALL, true) == 0x05,
        "write shorter than the register -> 05h");
  CHECK(register_session_error_code(SPSEC_ERROR_KEY_SET_INCOMPLETE, true) == 0x0A,
        "Key ID without key and salt -> 0Ah");
  CHECK(register_session_error_code(SPSEC_ERROR_IO, true) == 0x01, "other write error -> 01h");
}

int main(void) {
  configure_logging("CRITICAL");

  test_session_error_codes();
  test_register_is_key_set();
  test_register_validate_key_installation_sequence();
  test_register_check_access();

  if (g_failures) {
    fprintf(stderr, "\n%d register_validation check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All register_validation checks passed.\n");
  return 0;
}
