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

/** @file test_timestamp_reconstruction.c
 * @brief SPsec302 v1.44 §2.9.1: 64-bit timestamp rebuilt from n validity bits; exact within ±2^(n-1) ticks. */

#include "keys.h"
#include "messages.h"
#include "participant_channel.h"
#include "spsec_common.h"
#include "timer.h"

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

static void le64(uint64_t v, uint8_t out[8]) {
  for (int i = 0; i < 8; i++)
    out[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t rd64(const uint8_t in[8]) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--)
    v = (v << 8) | in[i];
  return v;
}

// Reconstruct a frame sent at `sent` by a receiver whose clock reads `local`.
static uint64_t reconstruct(uint64_t local, uint64_t sent, uint8_t n,
                            uint8_t padding, uint8_t *padding_out) {
  uint16_t stamp = (uint16_t)((padding << 12) | (sent & 0x0FFF));
  uint8_t trailer[8] = {(uint8_t)stamp, (uint8_t)(stamp >> 8)};
  uint8_t data[1] = {0};
  uint8_t tag[AUTH_TAG_SIZE] = {0};
  SPsecAppData *msg_ptr = spsecappdata_new(0x181, data, sizeof(data), 0, trailer,
                                           tag, sizeof(tag));
  uint8_t loc[8], out[8];
  le64(local, loc);
  participant_channel_restore_timestamp_and_padding(loc, msg_ptr, n, out);
  if (padding_out)
    *padding_out = msg_ptr->padding_size;
  spsecappdata_free(msg_ptr);
  return rd64(out);
}

int main(void) {
  configure_logging("CRITICAL");

  const uint64_t base = 0x0000001234567FF0ULL; // close to a 4096-tick rollover

  for (uint8_t n = SPSEC_TS_VALIDITY_BITS_MIN; n <= SPSEC_TS_VALIDITY_BITS_MAX; n++) {
    int64_t half = 1LL << (n - 1);
    char msg[128];

    // Inside the window: exact reconstruction, both directions.
    int64_t offsets[] = {0, 1, -1, half - 1, -half, 37, -37};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
      uint64_t sent = base + (uint64_t)offsets[i];
      snprintf(msg, sizeof(msg), "n=%u: offset %lld reconstructs exactly", n,
               (long long)offsets[i]);
      CHECK(reconstruct(base, sent, n, 0, NULL) == sent, msg);
    }

    // Just outside the window: a different timestamp (the tag then fails).
    snprintf(msg, sizeof(msg), "n=%u: offset +2^(n-1) is outside the window", n);
    CHECK(reconstruct(base, base + (uint64_t)half, n, 0, NULL) != base + (uint64_t)half, msg);
    snprintf(msg, sizeof(msg), "n=%u: offset -2^(n-1)-1 is outside the window", n);
    CHECK(reconstruct(base, base - (uint64_t)half - 1, n, 0, NULL) !=
              base - (uint64_t)half - 1,
          msg);
  }

  // The window is ±2^(n-1) ticks of 100 us: n=9 gives ±25.6 ms.
  CHECK((1u << (SPSEC_TS_VALIDITY_BITS_DEFAULT - 1)) * 100u == 25600u,
        "default n=9 is a +/-25.6 ms window");

  // Padding nibble is extracted independently of the validity bits.
  {
    uint8_t pad = 0;
    reconstruct(base, base + 3, 9, 0x0B, &pad);
    CHECK(pad == 0x0B, "padding size extracted from the stamp");
  }

  // Fixed tick (§2.11): the timer counts 100 us per tick.
  {
    FreeRunningTimer t;
    timer_init(&t, 8);
    CHECK(timer_get_tick_ns(&t) == 100000u, "timer ticks at 100 us");
    timer_destroy(&t);
  }

  if (g_failures) {
    fprintf(stderr, "\n%d timestamp_reconstruction check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All timestamp_reconstruction checks passed.\n");
  return 0;
}
