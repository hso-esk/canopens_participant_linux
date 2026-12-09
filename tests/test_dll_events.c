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

/** @file test_dll_events.c
 * @brief Unit tests for Data Link Layer (DLL) event detection. */

#include "dll_events.h"
#include "spsec_registers.h"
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

static void test_dll_init_and_registration(void) {
  printf("Testing DLL initialization and own CAN ID registration...\n");
  DLLEventContext ctx;
  CHECK(dll_events_init(&ctx, 120) == 0, "dll_events_init succeeds");
  CHECK(ctx.own_can_id_count == 26, "registers 26 control-plane CAN IDs (13 CPMTs x 2 modes)");
  CHECK(ctx.rx_overrun_detected == false, "rx_overrun initially false");
  CHECK(ctx.tx_overrun_detected == false, "tx_overrun initially false");

  /* Duplicate registration does not increase count */
  uint32_t first_id = ctx.own_can_ids[0];
  dll_events_register_own_can_id(&ctx, first_id);
  CHECK(ctx.own_can_id_count == 26, "re-registering existing ID is a no-op");

  dll_events_cleanup(&ctx);
  CHECK(ctx.own_can_id_count == 0, "dll_events_cleanup zeroes context");
}

static void test_dll_address_guard(void) {
  printf("Testing DLL Address ID guard (own CAN ID detection)...\n");
  DLLEventContext ctx;
  dll_events_init(&ctx, 120);

  /* Any of own registered IDs must trigger DLL_ADRID_GUARD */
  uint32_t own_hello_id = (uint32_t)(0x1E000000 | (0 << 8) | 120);
  uint16_t evt = dll_events_check_address_guard(&ctx, own_hello_id);
  CHECK(evt == SPSEC_DLL_ADRID_GUARD, "own control-plane ID triggers SPSEC_DLL_ADRID_GUARD");

  /* Other participant's ID must pass cleanly */
  uint32_t other_node_id = (uint32_t)(0x1E000000 | (0 << 8) | 121);
  evt = dll_events_check_address_guard(&ctx, other_node_id);
  CHECK(evt == 0, "other participant's ID does not trigger guard");

  /* Non-existent context returns 0 */
  CHECK(dll_events_check_address_guard(NULL, own_hello_id) == 0, "NULL context returns 0");

  dll_events_cleanup(&ctx);
}

static void test_dll_duplicate_frame(void) {
  printf("Testing DLL duplicate frame detection (CAN ID, length and data)...\n");
  DLLEventContext ctx;
  dll_events_init(&ctx, 120);

  uint32_t can_id = 0x181;
  uint64_t t0 = 1000000ULL;
  const uint8_t a[] = {1, 2, 3}, b[] = {1, 2, 4}, a_short[] = {1, 2};
  uint32_t sa = dll_events_content_signature(a, 3), sb = dll_events_content_signature(b, 3);

  /* No content given: no duplicate check */
  CHECK(dll_events_check_duplicate_frame(&ctx, can_id, t0) == 0, "no content: accepted");

  dll_events_set_frame_content(&ctx, sa);
  CHECK(dll_events_check_duplicate_frame(&ctx, can_id, t0) == 0, "first frame accepted");
  CHECK(ctx.last_received_can_id == can_id, "last_received_can_id updated");

  /* Equal ID, length and data as the frame immediately before: duplicate */
  dll_events_set_frame_content(&ctx, sa);
  CHECK(dll_events_check_duplicate_frame(&ctx, can_id, t0 + 500ULL) == SPSEC_DLL_DUP_FRAME_IGNORED,
        "same ID and data rejected as duplicate");
  dll_events_set_frame_content(&ctx, sa);
  CHECK(dll_events_check_duplicate_frame(&ctx, can_id, t0 + 900000ULL) == SPSEC_DLL_DUP_FRAME_IGNORED,
        "no time window: still the frame immediately before");

  /* Same ID, other data or other length: accepted (real traffic within 1 ms) */
  dll_events_set_frame_content(&ctx, sb);
  CHECK(dll_events_check_duplicate_frame(&ctx, can_id, t0 + 600ULL) == 0, "same ID, other data accepted");
  dll_events_set_frame_content(&ctx, dll_events_content_signature(a_short, 2));
  CHECK(dll_events_check_duplicate_frame(&ctx, can_id, t0 + 700ULL) == 0, "same ID, other length accepted");

  /* Other ID with the same data: accepted */
  dll_events_set_frame_content(&ctx, dll_events_content_signature(a_short, 2));
  CHECK(dll_events_check_duplicate_frame(&ctx, 0x201, t0 + 800ULL) == 0, "other ID accepted");

  CHECK(dll_events_check_duplicate_frame(NULL, can_id, t0) == 0, "NULL context returns 0");
  dll_events_cleanup(&ctx);
}

static void test_dll_overruns(void) {
  printf("Testing DLL RX and TX overrun detection...\n");
  DLLEventContext ctx;
  dll_events_init(&ctx, 120);

  CHECK(dll_events_check_rx_overrun(&ctx) == 0, "initial rx overrun is 0");
  CHECK(dll_events_check_tx_overrun(&ctx) == 0, "initial tx overrun is 0");

  /* Flag set: returns event and resets flag */
  ctx.rx_overrun_detected = true;
  CHECK(dll_events_check_rx_overrun(&ctx) == SPSEC_DLL_RX_OVERRUN, "detects rx overrun");
  CHECK(ctx.rx_overrun_detected == false, "rx overrun resets after reporting");
  CHECK(dll_events_check_rx_overrun(&ctx) == 0, "second call returns 0");

  ctx.tx_overrun_detected = true;
  CHECK(dll_events_check_tx_overrun(&ctx) == SPSEC_DLL_TX_OVERRUN, "detects tx overrun");
  CHECK(ctx.tx_overrun_detected == false, "tx overrun resets after reporting");
  CHECK(dll_events_check_tx_overrun(&ctx) == 0, "second call returns 0");

  /* NULL context safe */
  CHECK(dll_events_check_rx_overrun(NULL) == 0, "NULL rx overrun returns 0");
  CHECK(dll_events_check_tx_overrun(NULL) == 0, "NULL tx overrun returns 0");

  dll_events_cleanup(&ctx);
}

static void test_dll_process_received_frame(void) {
  printf("Testing dll_events_process_received_frame pipeline...\n");
  DLLEventContext ctx;
  dll_events_init(&ctx, 120);

  uint32_t own_id = ctx.own_can_ids[0];
  uint64_t now = 5000000ULL;

  /* Address ID guard takes precedence */
  uint16_t evt = dll_events_process_received_frame(&ctx, own_id, now);
  CHECK(evt == SPSEC_DLL_ADRID_GUARD, "pipeline catches address guard violation");

  /* Clean frame */
  uint32_t foreign_id = 0x601;
  evt = dll_events_process_received_frame(&ctx, foreign_id, now);
  CHECK(evt == 0, "pipeline accepts valid foreign frame");

  /* Duplicate foreign frame (same ID and content as the frame before) */
  const uint8_t d[] = {9, 9};
  dll_events_set_frame_content(&ctx, dll_events_content_signature(d, 2));
  evt = dll_events_process_received_frame(&ctx, foreign_id, now + 100ULL);
  CHECK(evt == 0, "pipeline accepts the first frame with content");
  dll_events_set_frame_content(&ctx, dll_events_content_signature(d, 2));
  evt = dll_events_process_received_frame(&ctx, foreign_id, now + 200ULL);
  CHECK(evt == SPSEC_DLL_DUP_FRAME_IGNORED, "pipeline catches duplicate frame");

  dll_events_cleanup(&ctx);
}

int main(void) {
  test_dll_init_and_registration();
  test_dll_address_guard();
  test_dll_duplicate_frame();
  test_dll_overruns();
  test_dll_process_received_frame();

  if (g_failures != 0) {
    fprintf(stderr, "\n%d dll_events check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All dll_events checks passed.\n");
  return 0;
}
