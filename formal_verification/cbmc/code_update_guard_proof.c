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

/*
 * CBMC proof of the D2h (Code Update File) accumulator guard.
 *
 * This is a *logic model*: it mirrors, line for line, the guard and copy in
 * register_apply_write_segment()'s SPSEC_REG_CODE_UPDATE_FILE branch
 * (spsec_participant/register_write_segment.c). It is self-contained on
 * purpose - pulling the real Participant struct (crypto_handler, wolfssl
 * types, buf[4096]) into the SAT formula makes CBMC exhaust memory on this
 * host, and the property here is pure bounded-integer arithmetic that does
 * not depend on any of that. Keep this in sync with the source if the guard
 * changes; test_register_write_status.c pins the length validation that
 * establishes `expected <= MAX` upstream.
 *
 * Property: for any attacker-chosen segment length and any reachable
 * accumulator state, the copy stays inside buf[] and len never exceeds MAX.
 */
#include <stdint.h>
#include <string.h>

/* The real buffer is SPSEC_REG_CODE_UPDATE_FILE_MAX_LEN = 4096. The guard is
 * pure bounded-integer arithmetic (data_len > expected - len), identical at
 * any size, so we model a small buffer to keep the symbolic memcpy's SAT
 * instance tractable; the safety argument does not depend on the value. */
#define MAX 64u

typedef struct {
  uint8_t buf[MAX];
  uint32_t len;
  uint32_t expected;
  int active;
} Accum;

uint32_t nondet_u32(void);
uint8_t nondet_u8(void);

/* Verbatim guard from register_apply_write_segment(), D2h case. */
static int apply_code_update_segment(Accum *a, const uint8_t *data, uint8_t data_len) {
  if (!a->active)
    return -1;
  if (data_len == 0)
    return -1;
  if ((uint32_t)data_len > a->expected - a->len) { /* overflow guard */
    a->len = 0; a->expected = 0; a->active = 0;    /* write_accum_reset */
    return -1;
  }
  memcpy(a->buf + a->len, data, data_len);         /* line 419 in source */
  a->len += data_len;
  return 0;
}

int main(void) {
  Accum a;
  /* Upstream invariant (register_check_write_status): expected is the
   * register length, validated <= MAX; len is what prior segments left. */
  a.expected = nondet_u32();
  a.len = nondet_u32();
  __CPROVER_assume(a.expected <= MAX);
  __CPROVER_assume(a.len <= a.expected);
  a.active = 1;

  uint8_t data_len = nondet_u8(); /* attacker-chosen, wire field is uint8_t */
  uint8_t data[256];

  int rc = apply_code_update_segment(&a, data, data_len);

  __CPROVER_assert(a.len <= MAX, "accumulator length stays within buf[]");
  (void)rc;
  return 0;
}
