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
 * CBMC proof: data-plane nonce uniqueness of the design described in the
 * journal paper (v2.2, Section V-D "Nonce Uniqueness Argument").
 *
 * This is a model of the paper's construction, not of the v1.44 code:
 *   nonce96  = timer (64 bit) || CAN ID field (16 bit) || salt (16 bit)
 *   nonce128 = nonce96 || 4 further bytes of the key-specific salt (Ascon)
 * The salt is fixed per Communication Key, so both frames below share it.
 *
 * CAN ID field of the frames protected by the group Communication Key:
 *   - data plane: 11-bit standard identifier (CiA 301/1301), <= 0x7FF
 *   - Sync Time broadcast: 29-bit ID, mt = CPMT_SYNC (9) in bits 15..8,
 *     bits 6..0 reserved (0), truncated to the low 16 bits
 *   - Secure Heartbeat: 29-bit ID, mt = CPMT_HB (10) in bits 15..8,
 *     Participant ID in bits 6..0, participant state in bits 23..16,
 *     truncated to the low 16 bits
 * Bit 7 (addressing) is left nondeterministic: the SPsec302 figure and text
 * disagree on its value for the heartbeat, and the result must not depend
 * on it. Priority and upper bits are nondeterministic as well.
 *
 * Property: if two frames under the same key have equal nonces, they have
 * the same timer value and belong to the same logical sender channel
 * (same data identifier, the Sync broadcast, or the heartbeat of the same
 * Participant). Together with the paper's normative sender obligation -
 * a node never reuses a timer value for a channel - this gives nonce
 * uniqueness. The obligation itself is an assumption, not checked here.
 * Two heartbeats of one Participant in one tick that differ only in the
 * state bits would collide, and are excluded by the same obligation.
 *
 * Mutations (each must make the check FAIL, see run_paper_design.sh):
 *   -DMUT_DATA29   data identifiers may use 29 bits (truncation collides)
 *   -DMUT_HB_MT=7  heartbeat message type below 8 (overlaps 0x700..0x7FF)
 *   -DMUT_ID8      CAN ID field of only 8 bits in the nonce
 */
#include <stdint.h>
#include <string.h>

#ifndef MUT_HB_MT
#define MT_HB 10u
#else
#define MT_HB ((uint32_t)(MUT_HB_MT))
#endif
#define MT_SYNC 9u

enum kind { K_DATA = 0, K_SYNC = 1, K_HB = 2 };

typedef struct {
  uint64_t timer;
  uint32_t kind;
  uint32_t can_id; /* 11-bit data ID or full 29-bit control ID */
} frame_t;

/* nondeterministic inputs */
uint64_t nondet_u64(void);
uint32_t nondet_u32(void);
uint16_t nondet_u16(void);

static uint32_t make_ctrl_id(uint32_t mt, uint32_t pid) {
  uint32_t upper = nondet_u32() & 0x1FFFu;   /* bits 28..16: priority, flags, st */
  uint32_t bit7 = nondet_u32() & 1u;
  return (upper << 16) | ((mt & 0xFFu) << 8) | (bit7 << 7) | (pid & 0x7Fu);
}

static frame_t nondet_frame(void) {
  frame_t f;
  f.timer = nondet_u64();
  f.kind = nondet_u32() % 3u;
  if (f.kind == K_DATA) {
#ifdef MUT_DATA29
    f.can_id = nondet_u32() & 0x1FFFFFFFu;
#else
    f.can_id = nondet_u32() & 0x7FFu;
#endif
  } else if (f.kind == K_SYNC) {
    f.can_id = make_ctrl_id(MT_SYNC, 0u);
  } else {
    f.can_id = make_ctrl_id(MT_HB, nondet_u32() & 0x7Fu);
  }
  return f;
}

/* Logical sender channel: who may transmit under this identifier. */
static uint32_t channel(const frame_t *f) {
  if (f->kind == K_DATA)
    return f->can_id;                         /* one producer per data ID */
  if (f->kind == K_SYNC)
    return 0x40000000u;                       /* the single Sync role */
  return 0x80000000u | (f->can_id & 0x7Fu);   /* heartbeat of one pid */
}

static uint16_t id_field(const frame_t *f) {
#ifdef MUT_ID8
  return (uint16_t)(f->can_id & 0xFFu);
#else
  return (uint16_t)(f->can_id & 0xFFFFu);
#endif
}

static void build_nonce96(const frame_t *f, uint16_t salt16, uint8_t n[12]) {
  for (int i = 0; i < 8; i++)
    n[i] = (uint8_t)(f->timer >> (56 - 8 * i));
  uint16_t id = id_field(f);
  n[8] = (uint8_t)(id >> 8);
  n[9] = (uint8_t)id;
  n[10] = (uint8_t)(salt16 >> 8);
  n[11] = (uint8_t)salt16;
}

static void build_nonce128(const uint8_t n96[12], const uint8_t ext[4],
                           uint8_t n[16]) {
  memcpy(n, n96, 12);
  memcpy(n + 12, ext, 4);
}

int main(void) {
  frame_t a = nondet_frame();
  frame_t b = nondet_frame();
  uint16_t salt16 = nondet_u16();          /* same key, same salt */
  uint8_t ext[4];
  for (int i = 0; i < 4; i++)
    ext[i] = (uint8_t)nondet_u32();

  uint8_t na[12], nb[12], wa[16], wb[16];
  build_nonce96(&a, salt16, na);
  build_nonce96(&b, salt16, nb);
  build_nonce128(na, ext, wa);
  build_nonce128(nb, ext, wb);

  if (memcmp(na, nb, 12) == 0) {
    __CPROVER_assert(a.timer == b.timer, "equal 96-bit nonce implies equal timer");
    __CPROVER_assert(channel(&a) == channel(&b),
                     "equal 96-bit nonce implies the same sender channel");
  }
  if (memcmp(wa, wb, 16) == 0) {
    __CPROVER_assert(a.timer == b.timer && channel(&a) == channel(&b),
                     "Ascon 128-bit extension keeps the nonce injective");
  }
  /* control identifiers never fall into the 11-bit data range */
  if (a.kind != K_DATA)
    __CPROVER_assert(id_field(&a) > 0x7FFu, "control ID field above 0x7FF");
  return 0;
}
