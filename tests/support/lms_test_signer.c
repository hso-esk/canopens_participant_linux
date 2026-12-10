/* Copyright (c) 2026 Hochschule Offenburg (ivESK) and EmSA GmbH.
 * FLM - Fieldbus Lifecycle Management. TEST ONLY.
 */
#include "lms_test_signer.h"

#include <stdlib.h>
#include <string.h>

#include "flm_sha256.h"

static void put32(uint8_t *b, uint32_t v) {
  b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8); b[3] = (uint8_t)v;
}

static unsigned W(uint32_t t) { return 1u << (t - 1u); }
static unsigned P(uint32_t t) { static const uint16_t p[4] = {265, 133, 67, 34}; return p[t - 1]; }
static unsigned LS(uint32_t t) { static const uint8_t ls[4] = {7, 6, 4, 0}; return ls[t - 1]; }

static unsigned coef(const uint8_t *s, unsigned i, unsigned w) {
  return (s[i * w / 8] >> (8 - (w * (i % (8 / w)) + w))) & ((1u << w) - 1);
}

/* x_q[i] = H(I || u32(q) || u16(i) || u8(0xff) || SEED)  (RFC 8554 Appendix A) */
static void ots_x(const lms_test_signer_t *s, uint32_t q, unsigned i, uint8_t out[32]) {
  uint8_t b[16 + 4 + 2 + 1 + 32];
  memcpy(b, s->I, 16);
  put32(b + 16, q);
  b[20] = (uint8_t)(i >> 8); b[21] = (uint8_t)i; b[22] = 0xff;
  memcpy(b + 23, s->seed, 32);
  flm_sha256(b, sizeof(b), out);
}

static void chain(const lms_test_signer_t *s, uint32_t q, unsigned i, unsigned from, unsigned to, uint8_t tmp[32]) {
  uint8_t b[16 + 4 + 2 + 1 + 32];
  memcpy(b, s->I, 16);
  put32(b + 16, q);
  b[20] = (uint8_t)(i >> 8); b[21] = (uint8_t)i;
  for (unsigned j = from; j < to; j++) {
    b[22] = (uint8_t)j;
    memcpy(b + 23, tmp, 32);
    flm_sha256(b, sizeof(b), tmp);
  }
}

static void ots_pub(const lms_test_signer_t *s, uint32_t q, uint8_t K[32]) {
  uint8_t hdr[22], tmp[32];
  flm_sha256_t c;
  memcpy(hdr, s->I, 16);
  put32(hdr + 16, q);
  hdr[20] = 0x80; hdr[21] = 0x80;
  flm_sha256_init(&c);
  flm_sha256_update(&c, hdr, 22);
  for (unsigned i = 0; i < P(s->ots_type); i++) {
    ots_x(s, q, i, tmp);
    chain(s, q, i, 0, (1u << W(s->ots_type)) - 1, tmp);
    flm_sha256_update(&c, tmp, 32);
  }
  flm_sha256_final(&c, K);
}

int lms_test_signer_init(lms_test_signer_t *s, const uint8_t seed[32], uint32_t lms_type, uint32_t ots_type) {
  if (lms_type < 5 || lms_type > 9 || ots_type < 1 || ots_type > 4) return -1;
  memset(s, 0, sizeof(*s));
  s->lms_type = lms_type;
  s->ots_type = ots_type;
  s->h = 5u * (lms_type - 4u);
  memcpy(s->seed, seed, 32);
  uint8_t d[32];
  flm_sha256(seed, 32, d);                         /* I = first 16 bytes of H(seed) */
  memcpy(s->I, d, 16);
  if (s->h > 15) return -1;                        /* test signer: keep keygen fast */
  uint32_t leaves = (uint32_t)1 << s->h;
  s->tree = calloc(2ul * leaves, 32);
  if (!s->tree) return -1;
  uint8_t b[16 + 4 + 2 + 64];
  memcpy(b, s->I, 16);
  for (uint32_t r = 2 * leaves - 1; r >= 1; r--) {
    put32(b + 16, r);
    if (r >= leaves) {
      uint8_t K[32];
      ots_pub(s, r - leaves, K);
      b[20] = 0x82; b[21] = 0x82;
      memcpy(b + 22, K, 32);
      flm_sha256(b, 22 + 32, s->tree + 32 * r);
    } else {
      b[20] = 0x83; b[21] = 0x83;
      memcpy(b + 22, s->tree + 32 * (2 * r), 32);
      memcpy(b + 54, s->tree + 32 * (2 * r + 1), 32);
      flm_sha256(b, sizeof(b), s->tree + 32 * r);
    }
  }
  return 0;
}

void lms_test_signer_free(lms_test_signer_t *s) {
  free(s->tree);
  s->tree = NULL;
}

void lms_test_signer_pub(const lms_test_signer_t *s, uint8_t out[60]) {
  put32(out, 1);
  put32(out + 4, s->lms_type);
  put32(out + 8, s->ots_type);
  memcpy(out + 12, s->I, 16);
  memcpy(out + 28, s->tree + 32, 32);
}

size_t lms_test_signer_sig_len(const lms_test_signer_t *s) {
  return 4 + 4 + 4 + 32 + P(s->ots_type) * 32u + 4 + s->h * 32u;
}

size_t lms_test_signer_sign(lms_test_signer_t *s, const uint8_t *msg, size_t len, uint8_t *out) {
  if (s->q >= (1ul << s->h)) return 0;
  uint32_t q = s->q++;
  unsigned w = W(s->ots_type), p = P(s->ots_type);
  uint8_t *o = out, C[32], Q[34], hdr[22];
  flm_sha256_t c;

  put32(o, 0); o += 4;                               /* HSS Nspk = 0 */
  put32(o, q); o += 4;
  put32(o, s->ots_type); o += 4;
  memcpy(hdr, s->seed, 22);                          /* deterministic C: test only */
  put32(hdr + 16, q);
  flm_sha256(hdr, sizeof(hdr), C);
  memcpy(o, C, 32); o += 32;

  memcpy(hdr, s->I, 16);
  put32(hdr + 16, q);
  hdr[20] = 0x81; hdr[21] = 0x81;
  flm_sha256_init(&c);
  flm_sha256_update(&c, hdr, 22);
  flm_sha256_update(&c, C, 32);
  flm_sha256_update(&c, msg, len);
  flm_sha256_final(&c, Q);
  unsigned sum = 0;
  for (unsigned i = 0; i < 256 / w; i++) sum += (1u << w) - 1 - coef(Q, i, w);
  sum <<= LS(s->ots_type);
  Q[32] = (uint8_t)(sum >> 8); Q[33] = (uint8_t)sum;
  for (unsigned i = 0; i < p; i++, o += 32) {
    ots_x(s, q, i, o);
    chain(s, q, i, 0, coef(Q, i, w), o);
  }

  put32(o, s->lms_type); o += 4;
  for (uint32_t r = ((uint32_t)1 << s->h) + q; r > 1; r >>= 1, o += 32) memcpy(o, s->tree + 32 * (r ^ 1), 32);
  return (size_t)(o - out);
}
