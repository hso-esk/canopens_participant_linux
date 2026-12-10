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

/**
 * @file fuzz_flm_receipt.c
 * @brief libFuzzer harness for the install receipt registers D4h/D5h (FLM ADR 0037, 0043):
 *        access checks, Write Initiate lengths, the D4h segment and the D5h read, in any order,
 *        any key selector and any length, the way configuration_loop.c and register_read_init.c
 *        call them. Invariant: a D5h read that succeeds gives 52 bytes starting with the D3h record (since flm-core
 *        1.3.0 but its bytes 12..13, the last result, which D3h withholds outside maintenance mode: 0 there).
 *        Needs SPSEC_FUZZ, SPSEC_WITH_FLM and SPSEC_FLM_RECEIPTS.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "keys.h"
#include "messages.h"
#include "participant.h"
#include "participant_flm.h"
#include "register_read.h"
#include "register_validation.h"
#include "register_write.h"
#include "spsec_registers.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int ready;
static const uint8_t SELECTORS[4] = {KEY_SELECTOR_ZERO, KEY_SELECTOR_SEED, KEY_SELECTOR_INTEGRATOR,
                                     KEY_SELECTOR_PROVISIONING};

static void init_once(void) {
  if (ready) return;
  char dir[] = "/tmp/fuzz_flm_receipt_XXXXXX";
  if (!mkdtemp(dir)) abort();
  char psk[sizeof(dir) + 16];
  snprintf(psk, sizeof(psk), "%s/psk.hex", dir);
  FILE *fp = fopen(psk, "w");
  if (!fp) abort();
  fputs("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n", fp);
  fclose(fp);
  setenv("SPSEC_FLM_PSK_FILE", psk, 1);
  unsetenv("SPSEC_FLM_KEK_FILE");
  unsetenv("SPSEC_FLM_HSS_PUBKEY_FILE");
  if (participant_flm_power_up(dir) != 0 || !participant_flm_receipts_enabled()) abort();
  ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (size < 1) return 0;
  Participant p;
  memset(&p, 0, sizeof(p));
  p.session.auth_tag_data_ptr = authtagparticipantdata_new();
  p.session.auth_tag_data_ptr->key_selector[0] = SELECTORS[data[0] & 3u];
  size_t i = 1;
  while (i + 1 < size) {
    uint8_t op = data[i++] & 3u, arg = data[i++];
    uint8_t reg = (arg & 0x80u) ? SPSEC_REG_FLM_RECEIPT : SPSEC_REG_FLM_RECEIPT_CHALLENGE;
    if (op == 0) {                                      /* Write Initiate, then one segment */
      uint32_t len = arg & 0x7Fu;
      if (register_check_write_status(&p, reg, len) == SPSEC_SUCCESS) {
        uint8_t n = (uint8_t)(size - i < 56 ? size - i : 56);
        if (i < size && n > (data[i] % 57u)) n = (uint8_t)(data[i] % 57u);
        uint8_t seg[56];
        memcpy(seg, data + i, n);
        i += n;
        SPsecClientWriteSegmentRequest *req = spsecwritesegmentrequest_new(120, 0, seg, n);
        if (req) {
          register_apply_write_segment(&p, req);
          spsecwritesegmentrequest_free(req);
        }
      }
    } else if (op == 1) {                               /* Read Initiate */
      if (register_check_access(&p, reg, false) == SPSEC_SUCCESS) {
        p.state_info.prepared_read_register = reg;
        uint8_t *d = NULL;
        uint32_t len = 0;
        if (register_prepare_read_segment_data(&p, &d, &len) == SPSEC_SUCCESS) {
          uint8_t st[SPSEC_REG_FLM_STATUS_LEN];
          participant_flm_status(st);
          /* the receipt is D3h as it is now; since flm-core 1.3.0 (review R2 finding F4) D3h withholds the last result
           * outside maintenance mode (bytes 12..13 read 0), the receipt carries it */
          if (len != SPSEC_REG_FLM_RECEIPT_LEN || !d || memcmp(d, st, 12) != 0 || memcmp(d + 14, st + 14, sizeof(st) - 14) != 0) abort();
          if ((st[12] | st[13]) && memcmp(d + 12, st + 12, 2) != 0) abort();
        }
        free(d);
      }
    } else if (op == 2) {                               /* another session */
      p.session.auth_tag_data_ptr->key_selector[0] = SELECTORS[arg & 3u];
    }
  }
  authtagparticipantdata_free(p.session.auth_tag_data_ptr);
  return 0;
}
