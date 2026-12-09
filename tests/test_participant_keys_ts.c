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

/** @file test_participant_keys_ts.c
 * @brief Even/odd Communication Key schedule (SPsec302 v1.44 §4.5), incl. the wrap below the first epoch. */

#include "participant_keys.h"
#include "spsec_common.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s\n", msg);                                    \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

#define EPOCH(e) ((uint64_t)(e) << 24)
#define HALF (1ULL << 23)
#define LAST_EPOCH ((1ULL << 40) - 1ULL)

static void expect(uint64_t t, uint64_t even_src, uint64_t odd_src, bool odd,
                   const char *msg) {
  uint64_t e = 0, o = 0;
  bool use_odd = !odd;
  comm_key_source_epochs(t, &e, &o, &use_odd);
  if (e != even_src || o != odd_src || use_odd != odd) {
    fprintf(stderr, "  %s: got even=%llu odd=%llu use_odd=%d\n", msg,
            (unsigned long long)e, (unsigned long long)o, use_odd);
    g_failures++;
  }
}

int main(void) {
  configure_logging("CRITICAL");

  // Epoch 4 (even key current, derived at the transition in epoch 3).
  // First half: the odd key of epoch 3 (from epoch 2) is still held.
  expect(EPOCH(4) + 5, 3, 2, false, "epoch 4, first half");
  // Second half: the transition in epoch 4 (bit 24 = 0) has produced the
  // odd key for epoch 5.
  expect(EPOCH(4) + HALF, 3, 4, false, "epoch 4, second half");
  // Epoch 5: odd key current (from epoch 4), even key of epoch 4 held.
  expect(EPOCH(5), 3, 4, true, "epoch 5, first half");
  // Epoch 5 second half: transition with bit 24 = 1 gives the even key for 6.
  expect(EPOCH(5) + HALF + 1, 5, 4, true, "epoch 5, second half");

  // Polarity (302 §4.5): a key derived at a transition with bit 24 = 0 is
  // the odd key, with bit 24 = 1 the even key.
  for (uint64_t src = 10; src < 14; src++) {
    uint64_t e, o;
    bool use_odd;
    comm_key_source_epochs(EPOCH(src) + HALF, &e, &o, &use_odd);
    bool odd_from_src = (o == src);
    bool even_from_src = (e == src);
    CHECK(odd_from_src == ((src & 1) == 0), "bit 24 = 0 at the transition yields the odd key");
    CHECK(even_from_src == ((src & 1) == 1), "bit 24 = 1 at the transition yields the even key");
  }

// Sync role starting at 1 (302 §2.11.1): epochs before 0 wrap modulo 2^40.
  expect(1, LAST_EPOCH, LAST_EPOCH - 1, false, "timestamp 1 (first commissioning)");
  expect(HALF, LAST_EPOCH, 0, false, "epoch 0, second half");
  expect(EPOCH(1), LAST_EPOCH, 0, true, "epoch 1, first half");

  // Both keys change only at bit-23 transitions.
  {
    uint64_t e1, o1, e2, o2;
    bool u;
    comm_key_source_epochs(EPOCH(7) + HALF, &e1, &o1, &u);
    comm_key_source_epochs(EPOCH(8) + HALF - 1, &e2, &o2, &u);
    CHECK(e1 == e2 && o1 == o2, "no key change between two bit-23 transitions");
  }

  // Salt layout (Fig. 3): bytes 0..4 = epoch (LE), bytes 5..11 = csalt[0..6].
  {
    const uint8_t csalt[CSALT_LEN] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t salt[COMM_KEY_SALT_LEN];
    comm_key_salt(0x0102030405ULL, csalt, salt);
    const uint8_t want[COMM_KEY_SALT_LEN] = {0x05, 0x04, 0x03, 0x02, 0x01, 0x11,
                                             0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    CHECK(memcmp(salt, want, sizeof(want)) == 0, "96-bit salt = epoch[40] || csalt[55..0]");
  }

  if (g_failures) {
    fprintf(stderr, "\n%d participant_keys_ts check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All participant_keys_ts checks passed.\n");
  return 0;
}
