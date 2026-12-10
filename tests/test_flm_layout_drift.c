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
 * @file test_flm_layout_drift.c
 * @brief platform/flm_layout_lpc55s16.h is a copy of the numbers of the LPC55S16 board (lpc_flm_layout.h of the board
 *        repository). With that checkout present (CMake: SPSEC_LPC55S16_REPO, default ../spsec-participant-lpc55s16)
 *        every number and the whole flm_layout_t are compared, so the two cannot drift apart silently. Without it
 *        the test is skipped (exit status 77).
 */
#include <stdio.h>
#include <string.h>

#ifndef SPSEC_BOARD_LAYOUT_PRESENT
int main(void) {
  printf("test_flm_layout_drift: SKIP (no board checkout: set SPSEC_LPC55S16_REPO)\n");
  return 77;
}
#else
#include "flm_layout_lpc55s16.h"
#include "lpc_flm_layout.h"

static int failures;
#define SAME(mine, board)                                                                          \
  do {                                                                                             \
    if ((unsigned long)(mine) != (unsigned long)(board)) {                                         \
      fprintf(stderr, "  DRIFT %s = 0x%lx, board %s = 0x%lx\n", #mine, (unsigned long)(mine), #board, \
              (unsigned long)(board));                                                             \
      failures++;                                                                                  \
    }                                                                                              \
  } while (0)
static void region(const char *what, flm_region_t a, flm_region_t b) {
  if (a.addr != b.addr || a.size != b.size) {
    fprintf(stderr, "  DRIFT %s: 0x%lx+0x%lx, board 0x%lx+0x%lx\n", what, (unsigned long)a.addr, (unsigned long)a.size,
            (unsigned long)b.addr, (unsigned long)b.size);
    failures++;
  }
}

int main(void) {
  printf("test_flm_layout_drift\n");
  SAME(SPSEC_LPC55_FLASH_PAGE_SIZE, LPC_FLASH_PAGE_SIZE);
  SAME(SPSEC_LPC55_FLM_BOOT_BASE, LPC_FLM_BOOT_BASE);
  SAME(SPSEC_LPC55_FLM_BOOT_SIZE, LPC_FLM_BOOT_SIZE);
  SAME(SPSEC_LPC55_FLM_SWAP_UNIT, LPC_FLM_SWAP_UNIT);
  SAME(SPSEC_LPC55_FLM_SLOT_A, LPC_FLM_SLOT_A);
  SAME(SPSEC_LPC55_FLM_SLOT_A_SIZE, LPC_FLM_SLOT_A_SIZE);
  SAME(SPSEC_LPC55_FLM_SLOT_B, LPC_FLM_SLOT_B);
  SAME(SPSEC_LPC55_FLM_SLOT_B_SIZE, LPC_FLM_SLOT_B_SIZE);
  SAME(SPSEC_LPC55_FLM_IMAGE_MAX, LPC_FLM_IMAGE_MAX);
  SAME(SPSEC_LPC55_FLM_PLAN, LPC_FLM_PLAN);
  SAME(SPSEC_LPC55_FLM_PLAN_SIZE, LPC_FLM_PLAN_SIZE);
  SAME(SPSEC_LPC55_FLM_STATE_A, LPC_FLM_STATE_A);
  SAME(SPSEC_LPC55_FLM_STATE_B, LPC_FLM_STATE_B);
  SAME(SPSEC_LPC55_FLM_MANIFEST_SIZE, LPC_FLM_MANIFEST_SIZE);
  SAME(SPSEC_LPC55_FLM_MANIFEST_A, LPC_FLM_MANIFEST_A);
  SAME(SPSEC_LPC55_FLM_MANIFEST_B, LPC_FLM_MANIFEST_B);
  SAME(SPSEC_LPC55_FLM_AREA_END, LPC_FLM_AREA_END);

  const flm_layout_t *m = &spsec_flm_layout_lpc55s16, *b = &lpc_flm_layout;
  region("state_a", m->state_a, b->state_a);
  region("state_b", m->state_b, b->state_b);
  SAME(m->component_count, b->component_count);
  for (unsigned i = 0; i < b->component_count && i < FLM_MAX_COMPONENTS; i++) {
    const flm_component_layout_t *x = &m->component[i], *y = &b->component[i];
    region("active_image", x->active_image, y->active_image);
    region("active_manifest", x->active_manifest, y->active_manifest);
    region("bank_image", x->bank_image, y->bank_image);
    region("bank_manifest", x->bank_manifest, y->bank_manifest);
    SAME(x->mode, y->mode);
    SAME(x->swap_unit, y->swap_unit);
    region("swap_plan", x->swap_plan, y->swap_plan);
  }
  region("fallback_image", m->fallback_image, b->fallback_image);
  region("fallback_manifest", m->fallback_manifest, b->fallback_manifest);
  printf("%s\n", failures ? "test_flm_layout_drift: FAILED" : "test_flm_layout_drift: PASSED");
  return failures ? 1 : 0;
}
#endif
