/* Copyright (c) 2026 Hochschule Offenburg (ivESK) and EmSA GmbH.
 * FLM - Fieldbus Lifecycle Management. TEST ONLY.
 */
#include "suit_test_builder.h"

#include <string.h>

#include "flm_aes.h"
#include "flm_sha256.h"
#include "verify_suit.h"

typedef struct { uint8_t *b; size_t n, cap; } cw_t;

static void put(cw_t *w, const uint8_t *d, size_t n) {
  if (w->n + n > w->cap) { w->cap = 0; return; }
  memcpy(w->b + w->n, d, n);
  w->n += n;
}
static void head(cw_t *w, int major, uint32_t v) {
  uint8_t h[5];
  size_t n;
  h[0] = (uint8_t)(major << 5);
  if (v < 24) { h[0] |= (uint8_t)v; n = 1; }
  else if (v < 256) { h[0] |= 24; h[1] = (uint8_t)v; n = 2; }
  else if (v < 65536) { h[0] |= 25; h[1] = (uint8_t)(v >> 8); h[2] = (uint8_t)v; n = 3; }
  else { h[0] |= 26; h[1] = (uint8_t)(v >> 24); h[2] = (uint8_t)(v >> 16); h[3] = (uint8_t)(v >> 8); h[4] = (uint8_t)v; n = 5; }
  put(w, h, n);
}
static void i32(cw_t *w, int32_t v) { if (v >= 0) head(w, 0, (uint32_t)v); else head(w, 1, (uint32_t)(-1 - v)); }
static void bstr(cw_t *w, const uint8_t *d, size_t n) { head(w, 2, (uint32_t)n); put(w, d, n); }
static void raw(cw_t *w, const char *hex_bytes, size_t n) { put(w, (const uint8_t *)hex_bytes, n); }
#define BUF(name, size) uint8_t name##_b[size]; cw_t name = {name##_b, 0, size}

static void digest_param(cw_t *w, const uint8_t *d, uint32_t defects) {
  BUF(x, 40);
  head(&x, 4, 2);
  i32(&x, (defects & STB_DIGEST_SHA512) ? -44 : -16);
  bstr(&x, d, 32);
  bstr(w, x.b, x.n);
}

/* RFC 3394 wrap (the device only unwraps) */
static void kw_wrap(const uint8_t *kek, size_t klen, const uint8_t *p, size_t n8, uint8_t *out) {
  flm_aes_t a;
  uint8_t b[16];
  size_t n = n8 / 8;
  flm_aes_setkey(&a, kek, klen);
  memset(out, 0xA6, 8);
  memcpy(out + 8, p, n8);
  for (unsigned j = 0; j < 6; j++)
    for (size_t i = 1; i <= n; i++) {
      memcpy(b, out, 8);
      memcpy(b + 8, out + 8 * i, 8);
      flm_aes_encrypt(&a, b, b);
      uint32_t t = (uint32_t)(n * j + i);
      for (int k = 0; k < 4; k++) b[7 - k] ^= (uint8_t)(t >> (8 * k));
      memcpy(out, b, 8);
      memcpy(out + 8 * i, b + 8, 8);
    }
}

/* bstr .cbor COSE_Encrypt, see suit_test_builder.h */
static void encryption_info(cw_t *w, const stb_opts_t *o) {
  uint32_t f = o->defects;
  if (o->enc_raw) { bstr(w, o->enc_raw, o->enc_raw_len); return; }
  int wide = o->lms ^ !!(f & STB_ENC_WRONG_ALG);
  size_t kl = wide ? 32 : 16;
  uint8_t wrapped[40], ct[8];
  kw_wrap(o->kek, o->lms ? 32 : 16, o->cek, kl, wrapped);
  BUF(e, 200);
  head(&e, 6, 96); head(&e, 4, 4);
  if (o->gcm) {                                   /* << {1: A128GCM / A256GCM} >>, {5: 12 B IV} */
    if (f & STB_ENC_PROTECTED) raw(&e, "\x40", 1); else raw(&e, wide ? "\x43\xa1\x01\x03" : "\x43\xa1\x01\x01", 4);
    head(&e, 5, 1); i32(&e, 5); bstr(&e, o->iv, 12);
  } else {
    if (f & STB_ENC_PROTECTED) raw(&e, "\x43\xa1\x03\x00", 4); else raw(&e, "\x40", 1);
    head(&e, 5, 2); i32(&e, 1); i32(&e, wide ? -65532 : -65534); i32(&e, 5); bstr(&e, o->iv, 16);
  }
  if (f & STB_ENC_CIPHERTEXT) { memcpy(ct, o->cipher_out, sizeof(ct)); bstr(&e, ct, sizeof(ct)); } else raw(&e, "\xf6", 1);
  head(&e, 4, (f & STB_ENC_TWO_RCPT) ? 2 : 1);
  for (int r = 0; r < ((f & STB_ENC_TWO_RCPT) ? 2 : 1); r++) {
    head(&e, 4, 3); raw(&e, "\x40", 1);
    head(&e, 5, (f & STB_ENC_KID) ? 2 : 1); i32(&e, 1); i32(&e, wide ? -5 : -3);
    if (f & STB_ENC_KID) { i32(&e, 4); bstr(&e, (const uint8_t *)"dev-0001", 8); }
    bstr(&e, wrapped, kl + 8);
  }
  bstr(w, e.b, e.n);
}

static size_t build(const stb_opts_t *o, int ab, uint8_t slot, uint32_t abf, uint8_t *out, size_t cap) {
  uint32_t f = o->defects;
  uint8_t d[32], dst[32];
  uint32_t sl = o->len + (o->kek && o->gcm ? 16u : 0u);   /* staged length: the GCM tag follows the ciphertext */
  flm_sha256(o->payload, o->len, d);
  memcpy(dst, d, 32);
  if (o->kek) {                                   /* staged bytes are the ciphertext */
    if (!o->enc_raw) {
      flm_aes_t a;
      int wide = o->lms ^ !!(f & STB_ENC_WRONG_ALG);
      memcpy(o->cipher_out, o->payload, o->len);
      flm_aes_setkey(&a, o->cek, wide ? 32 : 16);
      if (o->gcm) {
        static const uint8_t hdr[] = {0x83, 0x67, 'E', 'n', 'c', 'r', 'y', 'p', 't', 0x43, 0xa1, 0x01};
        uint8_t alg = wide ? 3 : 1;
        flm_ghash_t g;
        flm_aes_gcm_ctr(&a, o->iv, 0, o->cipher_out, o->len);
        flm_ghash_init(&g, &a);
        flm_ghash_aad(&g, hdr, sizeof(hdr));
        flm_ghash_aad(&g, &alg, 1);
        flm_ghash_aad(&g, (const uint8_t *)"\x40", 1);
        flm_ghash_ct(&g, o->cipher_out, o->len);
        flm_aes_gcm_tag(&g, &a, o->iv, o->cipher_out + o->len);
      } else {
        flm_aes_ctr(&a, o->iv, 0, o->cipher_out, o->len);
      }
    }
    flm_sha256(o->cipher_out, sl, dst);
  }
  int enc_active = o->kek && !(f & STB_ENC_ON_BANK), enc_bank = o->kek && (f & STB_ENC_ON_BANK);
  const uint8_t k = o->comp;
  const uint8_t *vendor = verify_suit_demo_vendor, *class_id = verify_suit_demo_class;
  uint8_t bad_vendor[16], bad_class[16];
  if (f & STB_WRONG_VENDOR) { memcpy(bad_vendor, vendor, 16); bad_vendor[15] ^= 1; vendor = bad_vendor; }
  if (f & STB_WRONG_CLASS) { memcpy(bad_class, class_id, 16); bad_class[0] ^= 0x80; class_id = bad_class; }

  /* shared sequence */
  BUF(sh, 480);
  if (ab) {
    int par = !(abf & STB_AB_NO_SLOT_PARAM), cond = !(abf & STB_AB_NO_SLOT_COND);
    head(&sh, 4, (uint32_t)(2 * (6 + cond)));
    i32(&sh, 12); raw(&sh, "\xf5", 1);
    i32(&sh, 20); head(&sh, 5, 2); i32(&sh, 1); bstr(&sh, vendor, 16); i32(&sh, 2); bstr(&sh, class_id, 16);
    i32(&sh, 1); i32(&sh, 15);
    i32(&sh, 2); i32(&sh, 15);
    i32(&sh, 12); i32(&sh, 0);
    i32(&sh, 20); head(&sh, 5, (uint32_t)(2 + par));             /* canonical order: 3, 5, 14 */
    i32(&sh, 3); digest_param(&sh, d, f);
    if (par) { i32(&sh, 5); head(&sh, 0, (abf & STB_AB_SLOT_2) ? 2u : slot); }
    i32(&sh, 14); head(&sh, 0, o->len);
    if (cond) { i32(&sh, 5); i32(&sh, 15); }
  } else {
  head(&sh, 4, (uint32_t)(2 * (8 - !!(f & STB_NO_VENDOR_CHECK) - !!(f & STB_NO_CLASS_CHECK))));
  i32(&sh, 12); raw(&sh, "\xf5", 1);
  i32(&sh, 20); head(&sh, 5, 2); i32(&sh, 1); bstr(&sh, vendor, 16); i32(&sh, 2); bstr(&sh, class_id, 16);
  if (!(f & STB_NO_VENDOR_CHECK)) { i32(&sh, 1); i32(&sh, 15); }
  if (!(f & STB_NO_CLASS_CHECK)) { i32(&sh, 2); i32(&sh, 15); }
  uint8_t dz[32];
  memcpy(dz, d, 32);
  if (f & STB_ACTIVE_DIFFERENT) dz[31] ^= 1;
  i32(&sh, 12); i32(&sh, 0); i32(&sh, 20); head(&sh, 5, 2); i32(&sh, 3); digest_param(&sh, dz, f); i32(&sh, 14); head(&sh, 0, o->len);
  i32(&sh, 12); i32(&sh, 1); i32(&sh, 20); head(&sh, 5, 2 + enc_bank); i32(&sh, 3); digest_param(&sh, dst, f); i32(&sh, 14); head(&sh, 0, sl);
  if (enc_bank) { i32(&sh, 19); encryption_info(&sh, o); }
  }

  /* common */
  BUF(cm, 520);
  const uint8_t ida[] = {0x81, 0x41, k}, idb[] = {0x82, 0x41, k, 0x44, 'b', 'a', 'n', 'k'};
  head(&cm, 5, 2);
  i32(&cm, 2);
  if (ab) {
    head(&cm, 4, (abf & STB_AB_WITH_BANK) ? 2 : 1);
    put(&cm, ida, sizeof(ida));
    if (abf & STB_AB_WITH_BANK) put(&cm, idb, sizeof(idb));
  } else {
  head(&cm, 4, (f & STB_UNKNOWN_COMPONENT) ? 3 : 2);
  put(&cm, ida, sizeof(ida));
  put(&cm, idb, sizeof(idb));
  }
  if (f & STB_UNKNOWN_COMPONENT) raw(&cm, "\x81\x41\x09", 3);
  i32(&cm, 4);
  bstr(&cm, sh.b, sh.n);

  /* validate, install */
  BUF(va, 16);
  if (f & STB_NO_SET_INDEX) { head(&va, 4, 2); i32(&va, 3); i32(&va, 15); }
  else { head(&va, 4, 4); i32(&va, 12); i32(&va, 0); i32(&va, 3); i32(&va, 15); }
  BUF(in, 300);
  if (ab) {                     /* encrypted: decrypted as part of the fetch, digest and size of the plaintext */
    head(&in, 4, (uint32_t)(((abf & STB_AB_NO_FETCH) ? 4 : 6) + (o->kek ? 2 : 0)));
    i32(&in, 12); i32(&in, 0);
    if (o->kek) { i32(&in, 20); head(&in, 5, 1); i32(&in, 19); encryption_info(&in, o); }
    if (!(abf & STB_AB_NO_FETCH)) { i32(&in, 21); i32(&in, 2); }
    i32(&in, 3); i32(&in, 15);
  } else {
  uint32_t items = 14 - ((f & STB_NO_FETCH) ? 2 : 0) - ((f & STB_NO_COPY) ? 2 : 0) + ((f & STB_TRY_EACH) ? 2 : 0) +
                   ((f & STB_URI) ? 2 : 0);
  head(&in, 4, items);
  i32(&in, 12); i32(&in, 1);
  if (f & STB_URI) { i32(&in, 20); head(&in, 5, 1); i32(&in, 21); raw(&in, "\x6b" "fieldbus:/0", 12); }
  if (!(f & STB_NO_FETCH)) { i32(&in, 21); i32(&in, 2); }
  i32(&in, 3); i32(&in, 15);
  i32(&in, 12); i32(&in, 0);
  i32(&in, 20); head(&in, 5, 1 + enc_active);
  if (enc_active) { i32(&in, 19); encryption_info(&in, o); }
  i32(&in, 22); i32(&in, 1);
  if (!(f & STB_NO_COPY)) { i32(&in, 22); i32(&in, 2); }
  i32(&in, 3); i32(&in, 15);
  if (f & STB_TRY_EACH) { i32(&in, 15); head(&in, 4, 0); }
  }

  /* manifest */
  BUF(ma, 1300);
  uint32_t members = 5 + !!(f & STB_TEXT) + !!(f & STB_INVOKE) + !!(f & STB_PAYLOAD_FETCH_SEQ);
  head(&ma, 5, members);
  if (f & STB_KEYS_UNORDERED) { i32(&ma, 2); head(&ma, 0, o->seq); i32(&ma, 1); i32(&ma, 1); }
  else { i32(&ma, 1); i32(&ma, (f & STB_VERSION_2) ? 2 : 1); i32(&ma, 2); head(&ma, 0, o->seq); }
  i32(&ma, 3); bstr(&ma, cm.b, cm.n);
  i32(&ma, 7); bstr(&ma, va.b, va.n);
  if (f & STB_INVOKE) { i32(&ma, 9); raw(&ma, "\x45\x84\x0c\x00\x17\x02", 6); }
  if (f & STB_PAYLOAD_FETCH_SEQ) { i32(&ma, 16); bstr(&ma, in.b, in.n); }
  if (f & STB_SEVERED_INSTALL) { i32(&ma, 20); head(&ma, 4, 2); i32(&ma, -16); bstr(&ma, d, 32); }
  else { i32(&ma, 20); bstr(&ma, in.b, in.n); }
  if (f & STB_TEXT) { i32(&ma, 23); raw(&ma, "\x47\xa1\x62" "en\xa1\x01\x60", 8); }

  /* bstr-wrapped manifest and its SUIT_Digest */
  BUF(mw, 1320);
  bstr(&mw, ma.b, ma.n);
  uint8_t md[32];
  flm_sha256(mw.b, mw.n, md);
  if (f & STB_BAD_MANIFEST_DIG) md[0] ^= 1;
  BUF(dg, 40);
  head(&dg, 4, 2); i32(&dg, -16); bstr(&dg, md, 32);

  /* COSE */
  int32_t alg = o->lms ? VERIFY_SUIT_ALG_HSS_LMS : VERIFY_SUIT_ALG_HMAC256;
  BUF(pr, 16);
  head(&pr, 5, (f & STB_EXTRA_PROT_HDR) ? 2 : 1); i32(&pr, 1); i32(&pr, alg);
  if (f & STB_EXTRA_PROT_HDR) { i32(&pr, 3); i32(&pr, 0); }
  BUF(tbs, 80);
  head(&tbs, 4, 4);
  if (o->lms) raw(&tbs, "\x6aSignature1", 11); else raw(&tbs, "\x64MAC0", 5);
  bstr(&tbs, pr.b, pr.n);
  raw(&tbs, "\x40", 1);
  bstr(&tbs, dg.b, dg.n);
  static uint8_t sig[4096];
  size_t slen;
  if (o->lms) slen = lms_test_signer_sign(o->signer, tbs.b, tbs.n, sig);
  else { flm_hmac_sha256(o->key, 32, tbs.b, tbs.n, sig); slen = 32; }
  static uint8_t cose_b[4200];
  cw_t cose = {cose_b, 0, sizeof(cose_b)};
  head(&cose, 6, o->lms ? 18 : 17);
  head(&cose, 4, 4);
  bstr(&cose, pr.b, pr.n);
  if (f & STB_KID) { head(&cose, 5, 1); i32(&cose, 4); bstr(&cose, (const uint8_t *)"kid-1", 5); }
  else head(&cose, 5, 0);
  if (f & STB_PAYLOAD_NOT_NIL) bstr(&cose, dg.b, dg.n); else raw(&cose, "\xf6", 1);
  bstr(&cose, sig, slen);

  static uint8_t aw_b[8600];
  cw_t aw = {aw_b, 0, sizeof(aw_b)};
  head(&aw, 4, (f & STB_TWO_AUTH_BLOCKS) ? 3 : 2);
  bstr(&aw, dg.b, dg.n);
  bstr(&aw, cose.b, cose.n);
  if (f & STB_TWO_AUTH_BLOCKS) bstr(&aw, cose.b, cose.n);

  cw_t env = {out, 0, cap};
  if (!(f & STB_UNTAGGED)) head(&env, 6, 107);
  head(&env, 5, (f & STB_EXTRA_ENV_MEMBER) ? 3 : 2);
  i32(&env, 2); bstr(&env, aw.b, aw.n);
  i32(&env, 3); put(&env, mw.b, mw.n);
  if (f & STB_EXTRA_ENV_MEMBER) { i32(&env, 20); bstr(&env, in.b, in.n); }
  if (f & STB_TRAILING_BYTE) raw(&env, "\x00", 1);
  if (!sh.cap || !cm.cap || !ma.cap || !mw.cap || !cose.cap || !aw.cap || !env.cap) return 0;
  return env.n;
}

size_t stb_build(const stb_opts_t *o, uint8_t *out, size_t cap) { return build(o, 0, 0, 0, out, cap); }

size_t stb_build_ab(const stb_opts_t *o, uint8_t slot, uint32_t ab_defects, uint8_t *out, size_t cap) {
  return build(o, 1, slot, ab_defects, out, cap);
}
