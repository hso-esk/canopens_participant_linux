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
 * @file test_flm_layout_lpc55s16.c
 * @brief The FLM layout "lpc55s16" (platform/flm_layout_lpc55s16.h): the board's firmware images through the
 *        participant's FLM port: install of an 84,360 byte image in swap mode, trial, confirm, revert after
 *        FLM_TRIAL_BOOTS unconfirmed starts, the largest image (99,328 bytes) and one byte more, and flash files
 *        of the other layout (refused, not read, not changed).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "participant_flm.h"
#include "spsec_common.h"
#include "spsec_registers.h"

#include "flm/flm_envelope.h"
#include "flm/flm_update.h"
#include "flm_layout_lpc55s16.h"
#include "suit_test_builder.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TEST_DIR "./test_flm_layout_lpc55s16_data"
#define PSK_FILE TEST_DIR "/psk.hex"
#define FLASH_FILE TEST_DIR "/flm_flash.bin"
#define REAL_IMAGE_LEN 84360u /* spsec_lpc55s16_p121.bin of the board build */

static const uint8_t PSK[32] = {0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL (line %d): %s\n", __LINE__, msg);                 \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

static uint32_t le32(const uint8_t *b) { return b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24; }
static int16_t le16s(const uint8_t *b) { return (int16_t)(b[0] | b[1] << 8); }

static uint8_t man[4096];
static uint8_t *blob, *payload;

/* image of @p len bytes (version-dependent content), as the envelope the participant takes: manifest + payload member */
static size_t make_blob(uint32_t version, uint32_t len) {
  for (uint32_t i = 0; i < len; i++) payload[i] = (uint8_t)(i * 7u + version * 13u + (i >> 9));
  stb_opts_t o = {.comp = 0, .seq = version, .payload = payload, .len = len, .defects = STB_URI, .lms = 0, .key = PSK};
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
  if (len > 0xFFFFu) { /* CBOR byte string head, shortest form */
    blob[n++] = 0x5A;
    blob[n++] = (uint8_t)(len >> 24);
    blob[n++] = (uint8_t)(len >> 16);
  } else {
    blob[n++] = 0x59;
  }
  blob[n++] = (uint8_t)(len >> 8);
  blob[n++] = (uint8_t)len;
  memcpy(blob + n, payload, len);
  return n + len;
}

/* D2h as the participant gets it: begin, the segments, end. 0: staged, -1: refused somewhere on the way. */
static int stage(uint32_t version, uint32_t len) {
  size_t bl = make_blob(version, len);
  if (!bl || participant_flm_d2h_begin((uint32_t)bl) != 0) return -1;
  for (size_t off = 0; off < bl; off += 1000) {
    size_t n = bl - off < 1000 ? bl - off : 1000;
    if (participant_flm_d2h_write((uint32_t)off, blob + off, n) != 0) return -1;
  }
  return participant_flm_d2h_end();
}

static void status(uint8_t *st) { participant_flm_status(st); }

static int power_up(void) { return participant_flm_power_up(TEST_DIR); }
static void power_cycle(void) {
  participant_flm_shutdown();
  CHECK(power_up() == 0, "power-up with FLM succeeds");
}

/* the flash file's bytes at addr hold payload[0..len) (the contents of the file are the flash from address 0) */
static int flash_holds(uint32_t addr, const uint8_t *ref, uint32_t len) {
  FILE *fp = fopen(FLASH_FILE, "rb");
  if (!fp) return 0;
  uint8_t *buf = malloc(len);
  int ok = buf && fseek(fp, (long)addr, SEEK_SET) == 0 && fread(buf, 1, len, fp) == len && memcmp(buf, ref, len) == 0;
  free(buf);
  fclose(fp);
  return ok;
}

static long file_size(const char *path) {
  struct stat sb;
  return stat(path, &sb) == 0 ? (long)sb.st_size : -1;
}

int main(void) {
  printf("test_flm_layout_lpc55s16\n");
  if (system("rm -rf " TEST_DIR) != 0 || mkdir(TEST_DIR, 0700) != 0) {
    fprintf(stderr, "cannot prepare " TEST_DIR "\n");
    return 1;
  }
  blob = malloc(SPSEC_LPC55_FLM_IMAGE_MAX + 2048);
  payload = malloc(SPSEC_LPC55_FLM_IMAGE_MAX + 16);
  if (!blob || !payload) return 1;
  FILE *fp = fopen(PSK_FILE, "w");
  for (size_t i = 0; i < sizeof(PSK); i++) fprintf(fp, "%02x", PSK[i]);
  fputc('\n', fp);
  fclose(fp);
  setenv("SPSEC_FLM_PSK_FILE", PSK_FILE, 1);
  unsetenv("SPSEC_FLM_KEK_FILE");
  unsetenv("SPSEC_FLM_FLASH_FILE");
  unsetenv("SPSEC_FLM_RECEIPT_KEY_FILE");
  setenv("SPSEC_FLM_LAYOUT", "lpc55s16", 1);
  setenv("SPSEC_FLM_SELFTEST_S", "3600", 1); /* no self-test confirmation unless a step asks for it */
  uint8_t st[SPSEC_REG_FLM_STATUS_LEN];

  /* 1. a fresh storage directory works; the layout's capacity covers the board's images */
  CHECK(power_up() == 0 && participant_flm_enabled(), "fresh storage: FLM enabled with layout lpc55s16");
  CHECK(participant_flm_d2h_capacity() >= SPSEC_LPC55_FLM_IMAGE_MAX, "capacity covers the largest image");
  CHECK(file_size(FLASH_FILE) == SPSEC_LPC55_FLM_AREA_END, "flash file has the size of the layout");
  status(st);
  CHECK(st[0] == 1 && (st[3] & 0x80u) && (st[3] & 0x20u) && le32(st + 4) == 0, "D3h: swap mode, nothing installed");

  /* 2. the real image size (84,360 bytes): staged, swapped in on trial, confirmed by the self-test */
  CHECK(stage(5, REAL_IMAGE_LEN) == 0, "84,360 byte image staged");
  status(st);
  CHECK(st[1] == 2 && le32(st + 8) == 5, "D3h: staged, version 5");
  CHECK(flash_holds(SPSEC_LPC55_FLM_SLOT_B, payload, REAL_IMAGE_LEN), "the image waits in slot B");
  power_cycle();
  CHECK(participant_flm_on_trial(), "after reset: version 5 runs on trial");
  status(st);
  CHECK(st[1] == 5 && ((st[3] & 0x82u) == 0x82u) && le32(st + 8) == 5, "D3h: trial, one trial boot, version 5");
  CHECK(flash_holds(SPSEC_LPC55_FLM_SLOT_A, payload, REAL_IMAGE_LEN), "the image runs in slot A, byte for byte");
  participant_flm_poll();
  CHECK(participant_flm_on_trial(), "not confirmed before the self-test time");
  participant_flm_confirm();
  CHECK(!participant_flm_on_trial(), "confirmed");
  status(st);
  CHECK(st[1] == 4 && le32(st + 4) == 5, "D3h: installed, version 5");
  power_cycle();
  status(st);
  CHECK(!participant_flm_on_trial() && le32(st + 4) == 5, "stays version 5 after another reset");

  /* 3. the self-test confirms by itself (SPSEC_FLM_SELFTEST_S) */
  participant_flm_shutdown();
  setenv("SPSEC_FLM_SELFTEST_S", "0", 1);
  CHECK(power_up() == 0, "power-up");
  CHECK(stage(6, 30000) == 0, "version 6 staged");
  static uint8_t v6[30000];
  memcpy(v6, payload, sizeof(v6));
  power_cycle();
  CHECK(participant_flm_on_trial(), "version 6 on trial");
  participant_flm_poll();
  CHECK(!participant_flm_on_trial(), "the self-test confirmed version 6");
  status(st);
  CHECK(le32(st + 4) == 6, "installed version 6");
  CHECK(flash_holds(SPSEC_LPC55_FLM_SLOT_A, v6, sizeof(v6)), "version 6 runs in slot A");

  /* 4. revert: no confirmation, FLM_TRIAL_BOOTS more starts swap the old image back */
  participant_flm_shutdown();
  setenv("SPSEC_FLM_SELFTEST_S", "3600", 1);
  CHECK(power_up() == 0, "power-up");
  CHECK(stage(7, REAL_IMAGE_LEN) == 0, "version 7 staged");
  power_cycle();
  CHECK(participant_flm_on_trial(), "version 7 on trial");
  int cycles = 0;
  while (participant_flm_on_trial() && cycles < FLM_TRIAL_BOOTS + 2) {
    participant_flm_poll();
    power_cycle();
    cycles++;
  }
  status(st);
  CHECK(!participant_flm_on_trial() && le32(st + 4) == 6, "reverted to version 6 without confirmation");
  CHECK(cycles <= FLM_TRIAL_BOOTS + 1, "within FLM_TRIAL_BOOTS unconfirmed starts");
  CHECK(flash_holds(SPSEC_LPC55_FLM_SLOT_A, v6, sizeof(v6)), "the old image runs in slot A again");
  CHECK(le16s(st + 12) == FLM_ERR_NOT_CONFIRMED || le16s(st + 12) == 0, "last result: not confirmed (or withheld)");

  /* 5. the largest image fits, one byte more is refused and changes nothing */
  CHECK(stage(8, SPSEC_LPC55_FLM_IMAGE_MAX) == 0, "99,328 byte image staged");
  power_cycle();
  CHECK(participant_flm_on_trial() && flash_holds(SPSEC_LPC55_FLM_SLOT_A, payload, SPSEC_LPC55_FLM_IMAGE_MAX),
        "99,328 byte image runs in slot A");
  participant_flm_confirm();
  status(st);
  CHECK(le32(st + 4) == 8, "installed version 8");
  CHECK(stage(9, SPSEC_LPC55_FLM_IMAGE_MAX + 1) != 0, "99,329 byte image refused");
  status(st);
  CHECK(st[1] == 3, "D3h: rejected");
  power_cycle();
  status(st);
  CHECK(le32(st + 4) == 8 && !participant_flm_on_trial(), "refused image: version 8 stays");
  CHECK(stage(9, SPSEC_LPC55_FLM_IMAGE_MAX) == 0, "a valid image is staged after the refusal");
  participant_flm_shutdown();

  /* 6. storage of the other layout: refused with a message, no crash, file untouched */
  long before = file_size(FLASH_FILE);
  setenv("SPSEC_FLM_LAYOUT", "host", 1);
  CHECK(power_up() == -1 && !participant_flm_enabled(), "lpc55s16 flash file, layout host: refused");
  CHECK(file_size(FLASH_FILE) == before, "the refused file is unchanged");
  setenv("SPSEC_FLM_FLASH_FILE", TEST_DIR "/host_flash.bin", 1);
  CHECK(power_up() == 0, "layout host on a fresh file works");
  CHECK(file_size(TEST_DIR "/host_flash.bin") > before, "host file has the host size");
  participant_flm_shutdown();
  setenv("SPSEC_FLM_LAYOUT", "lpc55s16", 1);
  long hb = file_size(TEST_DIR "/host_flash.bin");
  CHECK(power_up() == -1 && !participant_flm_enabled(), "host flash file, layout lpc55s16: refused");
  CHECK(file_size(TEST_DIR "/host_flash.bin") == hb, "the refused host file is unchanged");
  fp = fopen(TEST_DIR "/short.bin", "wb");
  fwrite("short", 1, 5, fp);
  fclose(fp);
  setenv("SPSEC_FLM_FLASH_FILE", TEST_DIR "/short.bin", 1);
  CHECK(power_up() == -1, "a truncated flash file is refused");
  CHECK(file_size(TEST_DIR "/short.bin") == 5, "the truncated file is unchanged");
  setenv("SPSEC_FLM_LAYOUT", "bogus", 1);
  CHECK(power_up() == -1, "an unknown layout name is refused");
  unsetenv("SPSEC_FLM_LAYOUT");
  unsetenv("SPSEC_FLM_FLASH_FILE");

  /* 7. the existing lpc55s16 storage reopens with its state (FLM-Boot installs what was staged) */
  setenv("SPSEC_FLM_LAYOUT", "lpc55s16", 1);
  CHECK(power_up() == 0, "the right layout reopens its storage");
  status(st);
  CHECK(participant_flm_on_trial() && st[1] == 5 && le32(st + 8) == 9, "state kept: the staged version 9 starts on trial");
  participant_flm_shutdown();

  free(blob);
  free(payload);
  printf(g_failures ? "test_flm_layout_lpc55s16: %d FAILED\n" : "test_flm_layout_lpc55s16: PASSED\n", g_failures);
  return g_failures ? 1 : 0;
}
