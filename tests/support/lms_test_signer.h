/* Copyright (c) 2026 Hochschule Offenburg (ivESK) and EmSA GmbH.
 * FLM - Fieldbus Lifecycle Management. TEST ONLY.
 */
/**
 * @file lms_test_signer.h
 * @brief Single-level HSS/LMS signer (RFC 8554 Appendix A key generation) so
 *        the C test suites can run under D1.2 option B.
 *
 * NOT a backend signer: no state persistence, deterministic "randomiser" C.
 * Its output is checked by the independent verifier path in two ways: the
 * device verifier passes the RFC 8554 vectors, and the vcan demo signs with
 * pyhsslms instead of this code.
 */
#ifndef LMS_TEST_SIGNER_H
#define LMS_TEST_SIGNER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint32_t lms_type, ots_type;
  uint8_t I[16], seed[32];
  uint32_t q, h;
  uint8_t *tree;            /* 2^(h+1) nodes x 32 B, heap (test only) */
} lms_test_signer_t;

/** Generate the whole tree. Returns 0 on success. */
int lms_test_signer_init(lms_test_signer_t *s, const uint8_t seed[32], uint32_t lms_type, uint32_t ots_type);
void lms_test_signer_free(lms_test_signer_t *s);

/** HSS public key with levels = 1 (60 B). */
void lms_test_signer_pub(const lms_test_signer_t *s, uint8_t out[60]);

/** Length of every signature this signer produces. */
size_t lms_test_signer_sig_len(const lms_test_signer_t *s);

/** Sign with the next leaf. Returns the signature length, 0 when exhausted. */
size_t lms_test_signer_sign(lms_test_signer_t *s, const uint8_t *msg, size_t len, uint8_t *out);

#endif /* LMS_TEST_SIGNER_H */
