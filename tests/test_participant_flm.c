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
 * @file test_participant_flm.c
 * @brief FLM behind D2h (SPSEC_WITH_FLM): register-level staging, FLM-Boot
 *        on power-up, D3h status, rejection and abort paths; with
 *        SPSEC_FLM_RECEIPTS the install receipt registers D4h/D5h.
 *
 * Envelopes are built with the test builder in tests/support (suit_test_builder.c) and
 * fed through register_check_write_status / register_apply_write_segment the
 * way configuration_loop.c does, without a CAN bus.
 */

// POSIX feature test for setenv()/unsetenv(); must come before any include.
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "messages.h"
#include "participant.h"
#include "participant_flm.h"
#include "register_read.h"
#include "register_validation.h"
#include "register_write.h"
#include "spsec_common.h"
#include "spsec_errors.h"
#include "spsec_registers.h"

#include "flm/flm_envelope.h"
#include "flm/flm_update.h"
#include "flm_lms.h"
#include "flm_sha256.h"
#include "suit_test_builder.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TEST_DIR "./test_participant_flm_data"
#define PSK_FILE TEST_DIR "/psk.hex"
#define SEG 32u

static const uint8_t PSK[32] = {0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
static const uint8_t OTHER[32] = {0x99};

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s\n", msg);                                    \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

static uint8_t payload[6000], man[4096], blob[4096 + sizeof(payload) + 32];

static lms_test_signer_t *g_signer;  /* set: build COSE_Sign1 HSS-LMS envelopes */

static size_t make_blob(const uint8_t *key, uint32_t version, uint32_t len) {
  for (uint32_t i = 0; i < len; i++) payload[i] = (uint8_t)(i * 7u + version);
  stb_opts_t o = {0, version, payload, len, STB_URI, g_signer != NULL, key, g_signer, NULL, NULL, NULL, NULL, NULL, 0};
  size_t ml = stb_build(&o, man, sizeof(man));
  if (!ml) return 0;
  size_t n = 0, i = 0;
  if (man[0] == 0xD8 && man[1] == 107) {
    blob[n++] = man[i++];
    blob[n++] = man[i++];
  }
  blob[n++] = (uint8_t)(man[i++] + 1);
  memcpy(blob + n, man + i, ml - i);
  n += ml - i;
  blob[n++] = (uint8_t)(0x60 + strlen(FLM_ENVELOPE_PAYLOAD_KEY));
  memcpy(blob + n, FLM_ENVELOPE_PAYLOAD_KEY, strlen(FLM_ENVELOPE_PAYLOAD_KEY));
  n += strlen(FLM_ENVELOPE_PAYLOAD_KEY);
  blob[n++] = 0x59;
  blob[n++] = (uint8_t)(len >> 8);
  blob[n++] = (uint8_t)len;
  memcpy(blob + n, payload, len);
  return n + len;
}

static void write_psk_file(void) {
  FILE *fp = fopen(PSK_FILE, "w");
  for (size_t i = 0; i < sizeof(PSK); i++) fprintf(fp, "%02x", PSK[i]);
  fputc('\n', fp);
  fclose(fp);
}

static void init_participant(Participant *p, uint8_t key_selector) {
  memset(p, 0, sizeof(*p));
  p->session.auth_tag_data_ptr = authtagparticipantdata_new();
  p->session.auth_tag_data_ptr->key_selector[0] = key_selector;
}

static void destroy_participant(Participant *p) {
  authtagparticipantdata_free(p->session.auth_tag_data_ptr);
  p->session.auth_tag_data_ptr = NULL;
}

/* Write Initiate + segments as configuration_loop.c does. Returns the index of
 * the first failing segment, -1 if all were accepted, -2 if Write Initiate failed. */
static int transfer(Participant *p, const uint8_t *data, size_t len, spsec_ret_t *init_ret) {
  spsec_ret_t r = register_check_write_status(p, SPSEC_REG_CODE_UPDATE_FILE, (uint32_t)len);
  if (init_ret) *init_ret = r;
  if (r != SPSEC_SUCCESS) return -2;
  int seg = 0;
  for (size_t off = 0; off < len; off += SEG, seg++) {
    uint8_t n = (uint8_t)(len - off < SEG ? len - off : SEG);
    uint8_t scratch[SEG];
    memcpy(scratch, data + off, n);
    SPsecClientWriteSegmentRequest *req = spsecwritesegmentrequest_new(120, (uint32_t)seg, scratch, n);
    spsec_ret_t ret = register_apply_write_segment(p, req);
    spsecwritesegmentrequest_free(req);
    p->state_info.write_done += n;
    if (ret != 0) return seg;
  }
  return -1;
}

static void status(uint8_t *st) { participant_flm_status(st); }
static uint32_t le32(const uint8_t *b) { return b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24; }
static int16_t le16s(const uint8_t *b) { return (int16_t)(b[0] | b[1] << 8); }

#if SPSEC_FLM_RECEIPTS
#define D4 SPSEC_REG_FLM_RECEIPT_CHALLENGE
#define D5 SPSEC_REG_FLM_RECEIPT
/* The tag as the FLM SUIT service checks it (FLM ADR 0037), component 0. */
static void receipt_tag(const uint8_t *psk, const uint8_t *st, const uint8_t *chal, uint8_t tag[32]) {
  uint8_t z[32] = {0}, k[32], m[14 + 1 + SPSEC_REG_FLM_STATUS_LEN + 16];
  flm_hkdf_sha256(z, 32, psk, 32, (const uint8_t *)"FLM receipt key v1", 18, k, 32);
  memcpy(m, "FLM receipt v1", 14);
  m[14] = 0;
  memcpy(m + 15, st, SPSEC_REG_FLM_STATUS_LEN);
  memcpy(m + 15 + SPSEC_REG_FLM_STATUS_LEN, chal, 16);
  flm_hmac_sha256(k, 32, m, sizeof(m), tag);
}

/* D4h as configuration_loop.c writes it: Write Initiate, then one segment (*seg_ret). */
static spsec_ret_t write_challenge(Participant *p, const uint8_t *c, uint32_t len, int *seg_ret) {
  spsec_ret_t r = register_check_write_status(p, D4, len);
  if (r != SPSEC_SUCCESS) return r;
  uint8_t scratch[32];
  memcpy(scratch, c, len);
  SPsecClientWriteSegmentRequest *req = spsecwritesegmentrequest_new(120, 0, scratch, (uint8_t)len);
  *seg_ret = register_apply_write_segment(p, req);
  spsecwritesegmentrequest_free(req);
  return r;
}

/* D5h as register_read_init.c reads it: access check, then the snapshot the segments deliver. */
static spsec_ret_t read_receipt(Participant *p, uint8_t *out, uint32_t *len) {
  *len = 0;
  spsec_ret_t r = register_check_access(p, D5, false);
  if (r != SPSEC_SUCCESS) return r;
  p->state_info.prepared_read_register = D5;
  uint8_t *d = NULL;
  r = register_prepare_read_segment_data(p, &d, len);
  if (r == SPSEC_SUCCESS && d) memcpy(out, d, *len);
  free(d);
  return r;
}
#endif

/* The cause of the last refusal as any reader of D3h sees it: the participant leaves maintenance mode at the end of every
 * D2h transfer, so with install receipts (a receipt key) flm-core 1.3.0 withholds it there (0; review R2 finding F4, FLM
 * ADR 0037) and the receipt (D5h) names it; without receipts D3h shows it as before. */
static int16_t d3h_cause(int16_t want) {
#if SPSEC_FLM_RECEIPTS
  return participant_flm_receipts_enabled() ? 0 : want;
#else
  return want;
#endif
}

#if SPSEC_FLM_RECEIPTS
/* the last result the receipt states (-32768 if there is none) */
static int16_t receipt_cause(Participant *p) {
  uint8_t c[16] = {0x77}, r[64];
  uint32_t rl = 0;
  int sr = -1;
  if (write_challenge(p, c, 16, &sr) != SPSEC_SUCCESS || sr != 0) return -32768;
  if (read_receipt(p, r, &rl) != SPSEC_SUCCESS || rl != SPSEC_REG_FLM_RECEIPT_LEN) return -32768;
  return le16s(r + 12);
}
#define CHECK_RECEIPT_CAUSE(p, want, what) CHECK(receipt_cause(p) == (want), what)
#else
#define CHECK_RECEIPT_CAUSE(p, want, what) ((void)0)
#endif

static void power_cycle(void) {
  participant_flm_shutdown();
  CHECK(participant_flm_power_up(TEST_DIR) == 0, "power-up with FLM succeeds");
}

int main(void) {
  printf("test_participant_flm\n");
  if (system("rm -rf " TEST_DIR) != 0 || mkdir(TEST_DIR, 0700) != 0) {
    fprintf(stderr, "cannot prepare " TEST_DIR "\n");
    return 1;
  }
  uint8_t st[SPSEC_REG_FLM_STATUS_LEN];

  /* 1. No PSK: FLM stays disabled, D2h keeps its plain 4096 byte behaviour. */
  unsetenv("SPSEC_FLM_PSK_FILE");
  CHECK(participant_flm_power_up(TEST_DIR) == 0, "power-up without PSK");
  CHECK(!participant_flm_enabled(), "disabled without SPSEC_FLM_PSK_FILE");
  status(st);
  CHECK(st[0] == 0, "D3h format 0 without FLM");
  Participant p;
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(register_check_write_status(&p, SPSEC_REG_CODE_UPDATE_FILE, 4097) != SPSEC_SUCCESS,
        "without FLM D2h refuses more than 4096 bytes");
#if SPSEC_FLM_RECEIPTS
  CHECK(!participant_flm_receipts_enabled(), "no receipts without FLM");
  CHECK(register_check_write_status(&p, D4, 16) == SPSEC_ERROR_REGISTER_INVALID, "without FLM: D4h not found");
  CHECK(register_check_access(&p, D5, false) == SPSEC_ERROR_REGISTER_INVALID, "without FLM: D5h not found");
#endif
  destroy_participant(&p);

  /* 2. With PSK: FLM-Boot runs, nothing installed. */
  write_psk_file();
  setenv("SPSEC_FLM_PSK_FILE", PSK_FILE, 1);
  unsetenv("SPSEC_FLM_KEK_FILE");
  unsetenv("SPSEC_FLM_FLASH_FILE");
  power_cycle();
  CHECK(participant_flm_enabled(), "enabled with PSK");
  CHECK(participant_flm_d2h_capacity() > SPSEC_REG_CODE_UPDATE_FILE_MAX_LEN, "capacity above 4096");
  status(st);
  CHECK(st[0] == 1 && le32(st + 4) == 0, "D3h: FLM available, nothing installed");

  /* 3. Access rule unchanged: D2h needs an Integrator Key session. */
  init_participant(&p, KEY_SELECTOR_PROVISIONING);
  CHECK(register_check_write_status(&p, SPSEC_REG_CODE_UPDATE_FILE, 100) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
        "Provisioning Key session may not write D2h");
  destroy_participant(&p);

  /* 4. Too large for the update bank: refused at Write Initiate. */
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(register_check_write_status(&p, SPSEC_REG_CODE_UPDATE_FILE, participant_flm_d2h_capacity() + 1) ==
            SPSEC_ERROR_REGISTER_INVALID_LENGTH,
        "above capacity: invalid length (err 04h)");
  destroy_participant(&p);

  /* 5. Valid 6000 byte update streams in 32 byte segments and is staged. */
  size_t bl = make_blob(PSK, 5, 6000);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(transfer(&p, blob, bl, NULL) == -1, "valid envelope: every segment accepted");
  CHECK(!p.write_accum.active, "transfer closed after the last segment");
  status(st);
  CHECK(st[1] == 2 && le32(st + 8) == 5, "D3h: staged, staged version 5");
  CHECK(le32(st + 4) == 0, "not installed before reset");
  destroy_participant(&p);

  /* 6. Power cycle (Device Reset): FLM-Boot installs. */
  power_cycle();
  status(st);
  CHECK(st[1] == 4 && le32(st + 4) == 5, "D3h after reset: installed version 5");

  /* 7. Tampered payload: last segment fails, ERR_DIGEST, version unchanged. */
  bl = make_blob(PSK, 6, 6000);
  blob[bl - 1] ^= 1;
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  int failed_at = transfer(&p, blob, bl, NULL);
  CHECK(failed_at == (int)((bl - 1) / SEG), "tampered payload fails at the last segment");
  status(st);
  CHECK(st[1] == 3 && le16s(st + 12) == d3h_cause(-11), "D3h: rejected, ERR_DIGEST (withheld with receipts)");
  CHECK_RECEIPT_CAUSE(&p, -11, "D5h: the receipt names ERR_DIGEST");
  destroy_participant(&p);
  power_cycle();
  status(st);
  CHECK(le32(st + 4) == 5, "tampered update not installed");

  /* 8. Foreign key: rejected while the manifest arrives, before payload segments. */
  bl = make_blob(OTHER, 7, 6000);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  failed_at = transfer(&p, blob, bl, NULL);
  CHECK(failed_at >= 0 && failed_at * SEG < bl - 6000, "foreign key fails before the payload");
  status(st);
  CHECK(st[1] == 3 && le16s(st + 12) == d3h_cause(-10), "D3h: rejected, ERR_AUTH (withheld with receipts)");
  CHECK_RECEIPT_CAUSE(&p, -10, "D5h: the receipt names ERR_AUTH");
  /* the rest of the transfer is refused */
  uint8_t one[1] = {0};
  SPsecClientWriteSegmentRequest *req = spsecwritesegmentrequest_new(120, 99, one, 1);
  CHECK(register_apply_write_segment(&p, req) != 0, "segments after a rejection are refused");
  spsecwritesegmentrequest_free(req);
  destroy_participant(&p);

  /* 9. Rollback. */
  bl = make_blob(PSK, 4, 3000);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(transfer(&p, blob, bl, NULL) >= 0, "older version refused");
  status(st);
  CHECK(le16s(st + 12) == d3h_cause(-12), "D3h: ERR_ROLLBACK (withheld with receipts)");
  CHECK_RECEIPT_CAUSE(&p, -12, "D5h: the receipt names ERR_ROLLBACK");
  destroy_participant(&p);

  /* 10. Session ends mid-transfer: FLM session aborted, a fresh transfer works. */
  bl = make_blob(PSK, 8, 6000);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(register_check_write_status(&p, SPSEC_REG_CODE_UPDATE_FILE, (uint32_t)bl) == SPSEC_SUCCESS,
        "Write Initiate accepted");
  for (int seg = 0; seg < 20; seg++) {
    req = spsecwritesegmentrequest_new(120, (uint32_t)seg, blob + seg * SEG, SEG);
    register_apply_write_segment(&p, req);
    spsecwritesegmentrequest_free(req);
    p.state_info.write_done += SEG;
  }
  write_accum_reset(&p.write_accum);             /* what participant_end_session() does */
  status(st);
  CHECK(st[1] != 1 && st[1] != 2, "after the session ended nothing is receiving or staged");
  destroy_participant(&p);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(transfer(&p, blob, bl, NULL) == -1, "retry after abort succeeds");
  destroy_participant(&p);
  power_cycle();
  status(st);
  CHECK(le32(st + 4) == 8, "retried update installed");

#if SPSEC_FLM_RECEIPTS
  /* 10b. Install receipts through D4h/D5h (FLM ADR 0037, 0043). */
  {
    uint8_t c[16], c2[16], r[64], t[32];
    uint32_t rl = 0;
    int sr = -1;
    for (int i = 0; i < 16; i++) {
      c[i] = (uint8_t)(0xA0 + i);
      c2[i] = (uint8_t)(0x50 + i);
    }
    CHECK(participant_flm_receipts_enabled(), "receipts on with PSK_UP");
    init_participant(&p, KEY_SELECTOR_INTEGRATOR);
    CHECK(read_receipt(&p, r, &rl) == SPSEC_ERROR_IO && rl == 0, "D5h without a challenge: no receipt");
    CHECK(register_check_write_status(&p, D4, 15) == SPSEC_ERROR_REGISTER_LENGTH_TOO_SMALL, "D4h: 15 bytes refused");
    CHECK(register_check_write_status(&p, D4, 17) == SPSEC_ERROR_REGISTER_INVALID_LENGTH, "D4h: 17 bytes refused");
    CHECK(write_challenge(&p, c, 16, &sr) == SPSEC_SUCCESS && sr == 0, "D4h: challenge accepted");
    CHECK(read_receipt(&p, r, &rl) == SPSEC_SUCCESS && rl == SPSEC_REG_FLM_RECEIPT_LEN, "D5h: 52-byte receipt");
    status(st);
    CHECK(memcmp(r, st, SPSEC_REG_FLM_STATUS_LEN) == 0 && le32(r + 4) == 8,
          "receipt: the D3h record now, installed version 8");
    receipt_tag(PSK, st, c, t);
    CHECK(memcmp(r + 20, t, 32) == 0, "receipt tag: HMAC with K_rcpt = HKDF(PSK_UP) over record and challenge");
    CHECK(read_receipt(&p, r, &rl) == SPSEC_ERROR_IO, "challenge used up: a second read gives no receipt");
    CHECK(write_challenge(&p, c, 16, &sr) == SPSEC_SUCCESS && sr == 0, "first challenge");
    CHECK(write_challenge(&p, c2, 16, &sr) == SPSEC_SUCCESS && sr == 0, "second challenge replaces it");
    CHECK(read_receipt(&p, r, &rl) == SPSEC_SUCCESS, "receipt for the newest challenge");
    receipt_tag(PSK, r, c2, t);
    CHECK(memcmp(r + 20, t, 32) == 0, "tag bound to the newest challenge");
    receipt_tag(PSK, r, c, t);
    CHECK(memcmp(r + 20, t, 32) != 0, "not to the replaced one");
    receipt_tag(OTHER, r, c2, t);
    CHECK(memcmp(r + 20, t, 32) != 0, "not verifiable with another PSK_UP");
    /* 16 bytes in two segments of 8: the first is refused, nothing stored */
    CHECK(register_check_write_status(&p, D4, 16) == SPSEC_SUCCESS, "D4h Write Initiate");
    req = spsecwritesegmentrequest_new(120, 0, c, 8);
    CHECK(register_apply_write_segment(&p, req) != 0, "D4h: a short segment is refused");
    spsecwritesegmentrequest_free(req);
    CHECK(read_receipt(&p, r, &rl) == SPSEC_ERROR_IO, "nothing stored from a refused segment");
    CHECK(register_check_access(&p, D4, false) == SPSEC_ERROR_REGISTER_WRITE_ONLY, "D4h is write-only");
    CHECK(register_check_write_status(&p, D5, 52) == SPSEC_ERROR_REGISTER_READ_ONLY, "D5h is read-only");
    destroy_participant(&p);
    init_participant(&p, KEY_SELECTOR_PROVISIONING);
    CHECK(register_check_write_status(&p, D4, 16) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
          "Provisioning Key session may not write D4h");
    CHECK(register_check_access(&p, D5, false) == SPSEC_ERROR_REGISTER_ACCESS_DENIED,
          "Provisioning Key session may not read D5h");
    destroy_participant(&p);
    init_participant(&p, KEY_SELECTOR_ZERO);
    CHECK(register_check_access(&p, D5, false) == SPSEC_ERROR_REGISTER_ACCESS_DENIED, "Zero Key session may not read D5h");
    destroy_participant(&p);
    /* a reset drops the challenge (RAM only) */
    init_participant(&p, KEY_SELECTOR_INTEGRATOR);
    CHECK(write_challenge(&p, c, 16, &sr) == SPSEC_SUCCESS && sr == 0, "challenge before the reset");
    destroy_participant(&p);
    power_cycle();
    CHECK(participant_flm_receipts_enabled(), "receipts on again after the reset");
    init_participant(&p, KEY_SELECTOR_INTEGRATOR);
    CHECK(read_receipt(&p, r, &rl) == SPSEC_ERROR_IO, "a reset drops the challenge");
    /* a refused update: the receipt states the refusal */
    bl = make_blob(PSK, 3, 3000);
    CHECK(transfer(&p, blob, bl, NULL) >= 0, "older version refused");
    CHECK(write_challenge(&p, c, 16, &sr) == SPSEC_SUCCESS && sr == 0, "challenge after the refusal");
    CHECK(read_receipt(&p, r, &rl) == SPSEC_SUCCESS && le16s(r + 12) == -12 && le32(r + 4) == 8,
          "receipt states ERR_ROLLBACK and the installed version 8");
    receipt_tag(PSK, r, c, t);
    CHECK(memcmp(r + 20, t, 32) == 0, "refusal receipt verifies");
    destroy_participant(&p);
  }
#endif

  /* 11. HSS-LMS profile (mti-23 RECOMMENDED): public key instead of PSK_UP, fresh device. */
  participant_flm_shutdown();
  static lms_test_signer_t signer;
  uint8_t pub[FLM_HSS_PUBKEY_LEN];
  CHECK(lms_test_signer_init(&signer, PSK, 5, 3) == 0, "LMS test signer");
  lms_test_signer_pub(&signer, pub);
  FILE *fp = fopen(TEST_DIR "/hss.pub", "w");
  for (size_t i = 0; i < sizeof(pub); i++) fprintf(fp, "%02x", pub[i]);
  fclose(fp);
  setenv("SPSEC_FLM_HSS_PUBKEY_FILE", TEST_DIR "/hss.pub", 1);
  CHECK(participant_flm_power_up(TEST_DIR) != 0, "PSK and HSS key together are refused");
  unsetenv("SPSEC_FLM_PSK_FILE");
  setenv("SPSEC_FLM_FLASH_FILE", TEST_DIR "/lms_flash.bin", 1);
  CHECK(participant_flm_power_up(TEST_DIR) == 0 && participant_flm_enabled(), "power-up with HSS public key");
#if SPSEC_FLM_RECEIPTS
  CHECK(!participant_flm_receipts_enabled(), "HSS-LMS: no receipts (no key shared with the service)");
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(register_check_write_status(&p, D4, 16) == SPSEC_ERROR_REGISTER_INVALID, "HSS-LMS: D4h not found");
  CHECK(register_check_access(&p, D5, false) == SPSEC_ERROR_REGISTER_INVALID, "HSS-LMS: D5h not found");
  destroy_participant(&p);
#endif
  g_signer = &signer;
  bl = make_blob(NULL, 3, 6000);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(bl && transfer(&p, blob, bl, NULL) == -1, "LMS envelope staged");
  destroy_participant(&p);
  power_cycle();
  status(st);
  CHECK(le32(st + 4) == 3, "LMS update installed");
  lms_test_signer_t other;                      /* signed by another key */
  CHECK(lms_test_signer_init(&other, OTHER, 5, 3) == 0, "second LMS signer");
  g_signer = &other;
  bl = make_blob(NULL, 4, 6000);
  init_participant(&p, KEY_SELECTOR_INTEGRATOR);
  CHECK(transfer(&p, blob, bl, NULL) >= 0, "foreign LMS signature refused");
  status(st);
  CHECK(le16s(st + 12) == -10, "D3h: ERR_AUTH for the foreign signature");
  destroy_participant(&p);
  g_signer = NULL;
  lms_test_signer_free(&signer);
  lms_test_signer_free(&other);
#if SPSEC_FLM_RECEIPT_KEY
  /* 11b. Device receipt key K_dr (FLM ADR 0044): HSS-LMS receipts with K_rcpt = HKDF(K_dr). */
  {
    static const uint8_t RK[32] = {0x5a, 0xa5, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                   17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0x77};
    uint8_t c[16], r[64], t[32];
    uint32_t rl = 0;
    int sr = -1;
    for (int i = 0; i < 16; i++) c[i] = (uint8_t)(0x30 + i);
    FILE *kf = fopen(TEST_DIR "/rk.hex", "w");
    for (size_t i = 0; i < sizeof(RK); i++) fprintf(kf, "%02x", RK[i]);
    fclose(kf);
    kf = fopen(TEST_DIR "/rk_short.hex", "w");
    fprintf(kf, "00112233\n");
    fclose(kf);
    participant_flm_shutdown();
    chmod(TEST_DIR "/rk.hex", 0644);
    setenv("SPSEC_FLM_RECEIPT_KEY_FILE", TEST_DIR "/rk.hex", 1);
    CHECK(participant_flm_power_up(TEST_DIR) != 0 && !participant_flm_enabled(),
          "receipt key file readable by others refused");
    chmod(TEST_DIR "/rk.hex", 0640);
    CHECK(participant_flm_power_up(TEST_DIR) != 0, "receipt key file readable by the group refused");
    chmod(TEST_DIR "/rk_short.hex", 0600);
    setenv("SPSEC_FLM_RECEIPT_KEY_FILE", TEST_DIR "/rk_short.hex", 1);
    CHECK(participant_flm_power_up(TEST_DIR) != 0, "receipt key of the wrong length refused");
    setenv("SPSEC_FLM_RECEIPT_KEY_FILE", TEST_DIR "/missing.hex", 1);
    CHECK(participant_flm_power_up(TEST_DIR) != 0, "missing receipt key file refused");
    chmod(TEST_DIR "/rk.hex", 0600);
    setenv("SPSEC_FLM_RECEIPT_KEY_FILE", TEST_DIR "/rk.hex", 1);
    CHECK(participant_flm_power_up(TEST_DIR) == 0 && participant_flm_enabled(), "HSS-LMS power-up with a receipt key");
    CHECK(participant_flm_receipts_enabled(), "HSS-LMS: receipts on with the device receipt key");
    init_participant(&p, KEY_SELECTOR_INTEGRATOR);
    CHECK(write_challenge(&p, c, 16, &sr) == SPSEC_SUCCESS && sr == 0, "HSS-LMS: D4h takes the challenge");
    CHECK(read_receipt(&p, r, &rl) == SPSEC_SUCCESS && rl == SPSEC_REG_FLM_RECEIPT_LEN, "HSS-LMS: D5h 52-byte receipt");
    status(st);
    CHECK(memcmp(r, st, 20) == 0 && le32(r + 4) == 3, "HSS-LMS receipt: the D3h record now, installed version 3");
    receipt_tag(RK, r, c, t);
    CHECK(memcmp(r + 20, t, 32) == 0, "HSS-LMS receipt tag: K_rcpt = HKDF(K_dr)");
    receipt_tag(PSK, r, c, t);
    CHECK(memcmp(r + 20, t, 32) != 0, "HSS-LMS receipt tag is not made with another key");
    CHECK(read_receipt(&p, r, &rl) == SPSEC_ERROR_IO, "HSS-LMS: challenge used up");
    destroy_participant(&p);
    /* the HMAC profile with a provisioned K_dr: K_dr wins over PSK_UP, on device and service alike */
    participant_flm_shutdown();
    unsetenv("SPSEC_FLM_HSS_PUBKEY_FILE");
    setenv("SPSEC_FLM_PSK_FILE", PSK_FILE, 1);
    setenv("SPSEC_FLM_FLASH_FILE", TEST_DIR "/rk_flash.bin", 1);
    CHECK(participant_flm_power_up(TEST_DIR) == 0 && participant_flm_receipts_enabled(), "HMAC power-up with a receipt key");
    init_participant(&p, KEY_SELECTOR_INTEGRATOR);
    CHECK(write_challenge(&p, c, 16, &sr) == SPSEC_SUCCESS && read_receipt(&p, r, &rl) == SPSEC_SUCCESS, "HMAC + K_dr: receipt");
    receipt_tag(RK, r, c, t);
    CHECK(memcmp(r + 20, t, 32) == 0, "HMAC + K_dr: tag with K_rcpt = HKDF(K_dr)");
    receipt_tag(PSK, r, c, t);
    CHECK(memcmp(r + 20, t, 32) != 0, "HMAC + K_dr: not with HKDF(PSK_UP)");
    destroy_participant(&p);
    participant_flm_shutdown();
    unsetenv("SPSEC_FLM_RECEIPT_KEY_FILE");
  }
#endif

  participant_flm_shutdown();
  if (system("rm -rf " TEST_DIR) != 0) fprintf(stderr, "cannot remove " TEST_DIR "\n");
  if (g_failures) {
    printf("FAILED: %d check(s)\n", g_failures);
    return 1;
  }
  printf("ALL PASSED\n");
  return 0;
}
