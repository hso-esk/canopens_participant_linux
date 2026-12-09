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

/** @file test_nvol_key_protect.c
 * @brief At-rest key/salt protection (SPsec201 §3.2): encrypted, path-bound, legacy migration. */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "nvol_key_protect.h"
#include "nvol_storage.h"
#include "spsec_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s\n", msg);                                    \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

static size_t file_size(const char *path_ptr) {
  FILE *f_ptr = fopen(path_ptr, "rb");
  if (!f_ptr)
    return 0;
  fseek(f_ptr, 0, SEEK_END);
  long n = ftell(f_ptr);
  fclose(f_ptr);
  return n < 0 ? 0 : (size_t)n;
}

static int contains(const char *path_ptr, const uint8_t *needle, size_t len) {
  uint8_t buf[256];
  FILE *f_ptr = fopen(path_ptr, "rb");
  if (!f_ptr)
    return 0;
  size_t n = fread(buf, 1, sizeof(buf), f_ptr);
  fclose(f_ptr);
  for (size_t i = 0; i + len <= n; i++)
    if (memcmp(buf + i, needle, len) == 0)
      return 1;
  return 0;
}

int main(void) {
  configure_logging("CRITICAL");
  char dir[] = "/tmp/spsec_nvol_protect_XXXXXX";
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 1;
  }
  unsetenv("SPSEC_DEVICE_KEY_FILE");
  CHECK(nvol_storage_init(dir, true) == 0, "storage init");
  CHECK(nvol_key_protect_active(), "device storage key created and active");

  char key_file[512];
  snprintf(key_file, sizeof(key_file), "%s/device_storage.key", dir);
  CHECK(file_size(key_file) == 32, "device storage key file holds 32 bytes");

  uint8_t key[KEY_LEN], salt[SALT_LEN], out[KEY_LEN];
  for (int i = 0; i < KEY_LEN; i++)
    key[i] = (uint8_t)(0xA0 + i);
  for (int i = 0; i < SALT_LEN; i++)
    salt[i] = (uint8_t)(0x50 + i);

  // 1. Round trip; plaintext never appears in the stored record
  CHECK(nvol_storage_write_key("keys/integrator", key) == 0, "1: write key");
  memset(out, 0, sizeof(out));
  CHECK(nvol_storage_read_key("keys/integrator", out) == 0, "1: read key");
  CHECK(memcmp(out, key, KEY_LEN) == 0, "1: key round trip");
  char rec[512];
  snprintf(rec, sizeof(rec), "%s/keys/integrator.bin", dir);
  CHECK(file_size(rec) == KEY_LEN + NVOL_SEAL_OVERHEAD, "1: sealed record size");
  CHECK(!contains(rec, key, 8), "1: key bytes not stored in clear");

  CHECK(nvol_storage_write_salt("keys/integrator_salt", salt) == 0, "1: write salt");
  CHECK(nvol_storage_read_salt("keys/integrator_salt", out) == 0, "1: read salt");
  CHECK(memcmp(out, salt, SALT_LEN) == 0, "1: salt round trip");

  // 2. Tampering is detected
  {
    FILE *f_ptr = fopen(rec, "r+b");
    fseek(f_ptr, NVOL_SEAL_MAGIC_LEN + NVOL_SEAL_NONCE_LEN + 3, SEEK_SET);
    int c = fgetc(f_ptr);
    fseek(f_ptr, -1, SEEK_CUR);
    fputc(c ^ 0x01, f_ptr);
    fclose(f_ptr);
    CHECK(nvol_storage_read_key("keys/integrator", out) != 0,
          "2: modified record rejected");
  }

  // 3. A record copied to another slot is rejected (path is bound)
  {
    CHECK(nvol_storage_write_key("keys/seed", key) == 0, "3: write seed key");
    char seed_rec[512], prov_rec[512];
    snprintf(seed_rec, sizeof(seed_rec), "%s/keys/seed.bin", dir);
    snprintf(prov_rec, sizeof(prov_rec), "%s/keys/provisioning.bin", dir);
    char cmd[1200];
    snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", seed_rec, prov_rec);
    CHECK(system(cmd) == 0, "3: copy record");
    CHECK(nvol_storage_read_key("keys/provisioning", out) != 0,
          "3: record moved to another slot rejected");
  }

  // 4. Plaintext record from an older version is read once and re-sealed
  {
    char legacy[512];
    snprintf(legacy, sizeof(legacy), "%s/keys/legacy.bin", dir);
    FILE *f_ptr = fopen(legacy, "wb");
    fwrite(key, 1, KEY_LEN, f_ptr);
    fclose(f_ptr);
    memset(out, 0, sizeof(out));
    CHECK(nvol_storage_read_key("keys/legacy", out) == 0, "4: legacy record read");
    CHECK(memcmp(out, key, KEY_LEN) == 0, "4: legacy key value");
    CHECK(file_size(legacy) == KEY_LEN + NVOL_SEAL_OVERHEAD, "4: legacy record re-sealed");
    CHECK(!contains(legacy, key, 8), "4: no plaintext left after migration");
  }

  // 5. Another device key cannot open the records
  {
    nvol_storage_cleanup();
    char other_key[512];
    snprintf(other_key, sizeof(other_key), "%s/other_device.key", dir);
    setenv("SPSEC_DEVICE_KEY_FILE", other_key, 1);
    CHECK(nvol_storage_init(dir, true) == 0, "5: reinit with other device key");
    CHECK(nvol_storage_read_salt("keys/integrator_salt", out) != 0,
          "5: record sealed under another device key rejected");
    unsetenv("SPSEC_DEVICE_KEY_FILE");
  }

  nvol_storage_cleanup();
  char cmd[600];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  if (system(cmd) != 0)
    fprintf(stderr, "cleanup of %s failed\n", dir);

  if (g_failures) {
    fprintf(stderr, "\n%d nvol_key_protect check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All nvol_key_protect checks passed.\n");
  return 0;
}
