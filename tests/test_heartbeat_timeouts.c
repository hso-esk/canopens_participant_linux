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

/** @file test_heartbeat_timeouts.c
 * @brief Tests for participant_check_heartbeat_timing() and participant_check_heartbeat_timeouts(). */

/* Must precede any include so unistd.h exposes usleep() under -std=c11. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "spsec_common.h"
#include "participant.h"
#include "timer.h"
#include "spsec_registers.h"
#include "register_write.h"
#include "messages.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;
#define CHECK(cond, msg)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL: %s\n", msg);                                    \
      g_failures++;                                                            \
    }                                                                          \
  } while (0)

// Set up a minimal Participant for testing.
static int init_test_participant(Participant *p_ptr) {
  memset(p_ptr, 0, sizeof(*p_ptr));
  if (timer_init(&p_ptr->timer, 8) != 0) {
    fprintf(stderr, "timer_init failed\n");
    return 1;
  }
  return 0;
}

// Tear down a test Participant.
static void destroy_test_participant(Participant *p_ptr) {
  timer_destroy(&p_ptr->timer);
}

int main(void) {
  configure_logging("CRITICAL");

  Participant p;
  if (init_test_participant(&p) != 0) {
    return 1;
  }

  // PART A: Early-return guards for heartbeat timing

  // A1: Disabled timing returns immediately
  p.heartbeat.timing = SPSEC_HEARTBEAT_DISABLED;
  {
    signed char ret = participant_check_heartbeat_timing(&p);
    CHECK(ret == 0, "A1: SPSEC_HEARTBEAT_DISABLED returns 0 immediately");
  }

  // A2: Active cycle not yet elapsed returns 0
  p.heartbeat.timing = SPSEC_HEARTBEAT_8S;
  p.heartbeat.last_sent = timer_get_current_time_us(&p.timer);
  {
    signed char ret = participant_check_heartbeat_timing(&p);
    CHECK(ret == 0, "A2: SPSEC_HEARTBEAT_8S cycle not elapsed returns 0");
  }

  // A3: Cycle position before slot offset waits for assigned slot
  p.heartbeat.timing = SPSEC_HEARTBEAT_1S; // 1,000,000 us cycle
  p.participant_id = 50;                  // 50ms slot = 50,000 us
  {
    // Set timestamp to 10000 ticks (100us each = 1,000,000us), so cycle_position ~ 0us (< 50,000us)
    uint8_t ts[8] = {0};
    uint64_t ticks = 10000ULL;
    for (int i = 0; i < 8; i++)
      ts[i] = (uint8_t)((ticks >> (i * 8)) & 0xFF);
    timer_set_timestamp(&p.timer, ts);
    p.heartbeat.last_sent = 0; // time_since_last >= cycle_us

    signed char ret = participant_send_heartbeat(&p);
    CHECK(ret == 0, "A3: cycle_position < slot_offset returns 0 (waits for slot)");
  }

// PART B (SPsec302 v1.44 §6.7.1): monitored from the first verified heartbeat; never-heard
// participants are not.
  p.state_info.state = SPSEC_STATE_SECURE;

  // B1: Disabled timing skips monitoring
  p.heartbeat.timing = SPSEC_HEARTBEAT_DISABLED;
  p.heartbeat.last_received[5] = 1;
  p.state_info.last_event = 0x1111;
  {
    signed char ret = participant_check_heartbeat_timeouts(&p);
    CHECK(ret == 0, "B1: SPSEC_HEARTBEAT_DISABLED returns 0");
    CHECK(p.heartbeat.last_received[5] == 1, "B1: table unchanged");
    CHECK(p.state_info.last_event == 0x1111, "B1: no event");
  }

  // B2: Never-heard participants are not monitored
  p.heartbeat.timing = SPSEC_HEARTBEAT_1S;
  memset(p.heartbeat.last_received, 0, sizeof(p.heartbeat.last_received));
  {
    signed char ret = participant_check_heartbeat_timeouts(&p);
    CHECK(ret == 0, "B2: returns 0");
    CHECK(p.state_info.last_event == 0x1111, "B2: no event for never-heard nodes");
    CHECK(p.state_info.state == SPSEC_STATE_SECURE, "B2: state stays SECURE");
  }

  // B3: Participant heard recently is not reported
  uint64_t now = timer_get_current_time_us(&p.timer);
  p.heartbeat.last_received[5] = now;
  {
    participant_check_heartbeat_timeouts(&p);
    CHECK(p.state_info.last_event == 0x1111, "B3: no event within 2.5x cycle");
    CHECK(p.heartbeat.last_received[5] == now, "B3: still monitored");
  }

  // B4: Heartbeat lost: EFxxh, WARNING, monitoring stops
  p.heartbeat.timing = SPSEC_HEARTBEAT_250MS; // timeout 625 ms
  p.heartbeat.last_received[5] = timer_get_current_time_us(&p.timer);
  usleep(700000);
  p.heartbeat.last_received[9] = timer_get_current_time_us(&p.timer); // still alive
  {
    participant_check_heartbeat_timeouts(&p);
    CHECK(p.state_info.last_event == (SPSEC_SDP_HB_LOSS_BASE + 5),
          "B4: last_event == SDP_HB_LOSS for participant 5 (0xEF05)");
    CHECK(p.state_info.state == SPSEC_STATE_WARNING, "B4: heartbeat loss -> WARNING");
    CHECK(p.heartbeat.last_received[5] == 0, "B4: lost participant no longer monitored");
    CHECK(p.heartbeat.last_received[9] != 0, "B4: other participant still monitored");
  }

  // B5: A lost participant is not reported again until heard again
  p.state_info.last_event = 0x2222;
  {
    participant_check_heartbeat_timeouts(&p);
    CHECK(p.state_info.last_event == 0x2222, "B5: no repeated loss event");
  }

  destroy_test_participant(&p);

  if (g_failures) {
    fprintf(stderr, "\n%d heartbeat_timeouts check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All heartbeat_timeouts checks passed.\n");
  return 0;
}
