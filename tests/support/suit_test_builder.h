/* Copyright (c) 2026 Hochschule Offenburg (ivESK) and EmSA GmbH.
 * FLM - Fieldbus Lifecycle Management. TEST ONLY.
 */
/**
 * @file suit_test_builder.h
 * @brief Builds SUIT envelopes in the FLM application profile for the C tests,
 *        with optional defects for negative tests.
 *
 * flm-core's tools/suit.py builds the same bytes in Python (cbor2) for the
 * backend; flm-core's own test suite checks both produce identical envelopes.
 *
 * Encrypted (kek set): the bank digest is over the ciphertext, the install
 * override of the active slot adds 19: << COSE_Encrypt >> (A128/A256 KW + CTR).
 *
 * Shape (component k, D = SHA-256 of the payload, L = its length):
 *   107({ 2: << [ << [-16, digest(manifest)] >>, << COSE_Mac0 / COSE_Sign1 >> ] >>,
 *         3: << { 1: 1, 2: seq,
 *                 3: << { 2: [ [h'kk'], [h'kk', 'bank'] ],
 *                         4: << [ 12, true, 20, {1: vendor, 2: class}, 1, 15, 2, 15,
 *                                 12, 0, 20, {3: << [-16, D] >>, 14: L},
 *                                 12, 1, 20, {3: << [-16, D] >>, 14: L} ] >> } >>,
 *                 7: << [ 12, 0, 3, 15 ] >>,
 *                 20: << [ 12, 1, 21, 2, 3, 15, 12, 0, 20, {22: 1}, 22, 2, 3, 15 ] >> } >> })
 */
#ifndef SUIT_TEST_BUILDER_H
#define SUIT_TEST_BUILDER_H

#include <stddef.h>
#include <stdint.h>

#include "lms_test_signer.h"

/* defects (bit flags) */
#define STB_NO_VENDOR_CHECK   0x00000001u
#define STB_NO_CLASS_CHECK    0x00000002u
#define STB_NO_COPY           0x00000004u
#define STB_NO_FETCH          0x00000008u
#define STB_TRY_EACH          0x00000010u  /* unsupported command */
#define STB_SEVERED_INSTALL   0x00000020u  /* install given as a digest */
#define STB_KEYS_UNORDERED    0x00000040u
#define STB_PAYLOAD_NOT_NIL   0x00000080u
#define STB_EXTRA_PROT_HDR    0x00000100u
#define STB_TWO_AUTH_BLOCKS   0x00000200u
#define STB_UNKNOWN_COMPONENT 0x00000400u
#define STB_DIGEST_SHA512     0x00000800u
#define STB_TRAILING_BYTE     0x00001000u
#define STB_ACTIVE_DIFFERENT  0x00002000u
#define STB_WRONG_VENDOR      0x00004000u
#define STB_WRONG_CLASS       0x00008000u
#define STB_BAD_MANIFEST_DIG  0x00010000u  /* digest in the auth wrapper does not match */
#define STB_NO_SET_INDEX      0x00020000u  /* validate sequence without set-component-index */
#define STB_VERSION_2         0x00040000u
#define STB_EXTRA_ENV_MEMBER  0x00080000u
#define STB_PAYLOAD_FETCH_SEQ 0x00100000u  /* install commands in suit-payload-fetch (16) */
/* encryption defects (with kek set) */
#define STB_ENC_ON_BANK       0x00200000u  /* encryption-info on the update bank instead of the active slot */
#define STB_ENC_WRONG_ALG     0x00400000u  /* content/key-wrap algorithms of the other profile */
#define STB_ENC_PROTECTED     0x00800000u  /* non-empty protected header in COSE_Encrypt */
#define STB_ENC_TWO_RCPT      0x20000000u  /* two recipients */
#define STB_ENC_CIPHERTEXT    0x40000000u  /* ciphertext embedded instead of detached */
/* valid variations */
#define STB_URI               0x01000000u  /* uri parameter (ignored) */
#define STB_TEXT              0x02000000u  /* text section */
#define STB_UNTAGGED          0x04000000u  /* envelope without tag 107 */
#define STB_KID               0x08000000u  /* kid in the unprotected header */
#define STB_INVOKE            0x10000000u  /* invoke sequence */
#define STB_ENC_KID           0x80000000u  /* kid in the recipient header */

typedef struct {
  uint8_t comp;
  uint32_t seq;
  const uint8_t *payload;
  uint32_t len;
  uint32_t defects;
  int lms;                          /* 0: COSE_Mac0 HMAC with key, 1: COSE_Sign1 HSS with signer */
  const uint8_t *key;               /* 32 B */
  lms_test_signer_t *signer;
  const uint8_t *kek;               /* NULL: plain payload; else 16 B (A) / 32 B (B): encrypt with cek and iv */
  const uint8_t *cek;
  const uint8_t *iv;                /* 16 B */
  uint8_t *cipher_out;              /* receives the encrypted payload (len bytes) */
  const uint8_t *enc_raw;           /* optional: use these encryption-info bytes (bstr content) verbatim, */
  size_t enc_raw_len;               /*   cipher_out then holds the given ciphertext and is not written */
  uint8_t gcm;                      /* 1: AES-GCM (first 12 B of iv; cipher_out gets len + 16 bytes: ciphertext, tag) */
} stb_opts_t;

/** Build into @p out (capacity @p cap). Returns the envelope length, 0 on overflow. */
size_t stb_build(const stb_opts_t *o, uint8_t *out, size_t cap);

/* A/B defects (stb_build_ab) */
#define STB_AB_NO_SLOT_COND   0x01u  /* component-slot parameter without the condition */
#define STB_AB_NO_SLOT_PARAM  0x02u  /* condition without the parameter */
#define STB_AB_SLOT_2         0x04u  /* slot index 2 */
#define STB_AB_NO_FETCH       0x08u
#define STB_AB_WITH_BANK      0x10u  /* also lists the copy-mode bank component */

/**
 * A/B manifest (FLM ADR 0013): one component [h'kk'] bound to @p slot with
 * suit-parameter-component-slot and suit-condition-component-slot, fetched in
 * place, no copy. Uses comp, seq, payload, len, lms, key, signer of @p o
 * (defects of @p o apply to the authentication wrapper only).
 */
size_t stb_build_ab(const stb_opts_t *o, uint8_t slot, uint32_t ab_defects, uint8_t *out, size_t cap);

#endif /* SUIT_TEST_BUILDER_H */
