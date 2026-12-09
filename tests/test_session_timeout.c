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

/** @file test_session_timeout.c
 * @brief Unit tests for check_session_timeout() function. */

#include "spsec_common.h"
#include "participant.h"
#include "timer.h"
#include "spsec_errors.h"
#include "spsec_registers.h"
#include "register_operations.h"

#include <stdint.h>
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

  // Session times are platform_monotonic_us() values (register_operations.c)
  uint64_t t0 = platform_monotonic_us();

  // Case 1: Inactive session returns success immediately
  p.session.active = false;
  p.state_info.state = SPSEC_STATE_CONFIGURATION;
  {
    spsec_ret_t ret = check_session_timeout(&p);
    CHECK(ret == SPSEC_SUCCESS,
          "Case 1: inactive session returns SPSEC_SUCCESS");
    CHECK(p.state_info.state == SPSEC_STATE_CONFIGURATION,
          "Case 1: state unchanged (CONFIGURATION)");
  }

  // Case 2: Opening session (WAITING) times out: session reset, state kept
  p.session.active = true;
  p.session.timeout_us = 0; // any elapsed time exceeds it
  p.session.last_activity = t0;
  p.state_info.state = SPSEC_STATE_WAITING;
  p.state_info.last_event = 0;
  {
    spsec_ret_t ret = check_session_timeout(&p);
    CHECK(ret == SPSEC_ERROR_SESSION_TIMEOUT,
          "Case 2: timeout returns SPSEC_ERROR_SESSION_TIMEOUT");
    CHECK(p.session.active == false, "Case 2: session.active becomes false");
    CHECK(p.state_info.last_event == SPSEC_SESS_TIMEOUT,
          "Case 2: last_event is SPSEC_SESS_TIMEOUT (0x5E04)");
    CHECK(p.state_info.state == SPSEC_STATE_WAITING, "Case 2: state stays WAITING");
  }

  // Case 3: Configuration session times out: leaves CONFIGURATION, key erased
  p.session.active = true;
  p.session.timeout_us = 0;
  p.session.last_activity = t0;
  memset(p.session.key, 0xAA, sizeof(p.session.key));
  p.state_info.state = SPSEC_STATE_CONFIGURATION;
  p.state_info.last_event = 0;
  {
    static const uint8_t zero[sizeof(p.session.key)] = {0};
    spsec_ret_t ret = check_session_timeout(&p);
    CHECK(ret == SPSEC_ERROR_SESSION_TIMEOUT,
          "Case 3: timeout returns SPSEC_ERROR_SESSION_TIMEOUT");
    CHECK(p.session.active == false, "Case 3: session.active becomes false");
    CHECK(p.state_info.last_event == SPSEC_SESS_TIMEOUT,
          "Case 3: last_event is SPSEC_SESS_TIMEOUT (0x5E04)");
    CHECK(p.state_info.state == SPSEC_STATE_WAITING,
          "Case 3: EXIT_CONFIG -> WAITING");
    CHECK(memcmp(p.session.key, zero, sizeof(zero)) == 0,
          "Case 3: session key erased");
  }

  // Case 4: Recent valid activity keeps a long session alive; the server
  // never emits the client-side SESS_RESPONSE_TIMEOUT
  p.session.active = true;
  p.session.timeout_us = DEFAULT_SESSION_TIMEOUT_US; // 1 s between requests, SPsec302 v1.42 §6.1
  session_note_activity(&p);
  p.state_info.state = SPSEC_STATE_CONFIGURATION;
  p.state_info.last_event = 0;
  {
    spsec_ret_t ret = check_session_timeout(&p);
    CHECK(ret == SPSEC_SUCCESS, "Case 4: active session within the 1 s timeout stays open");
    CHECK(p.session.active == true, "Case 4: session.active stays true");
    CHECK(p.state_info.last_event != SPSEC_SESS_RESPONSE_TIMEOUT,
          "Case 4: no SESS_RESPONSE_TIMEOUT on the server");
  }

  // Case 4b: a time sync between two session messages (timer jump) does not end the session.
  {
    // backward first: once the timer is synchronized it refuses large backward jumps
    static const int64_t jumps[] = {-1000000LL, 1000000000000LL};
    for (size_t i = 0; i < sizeof(jumps) / sizeof(jumps[0]); i++) {
      p.session.active = true;
      p.session.timeout_us = DEFAULT_SESSION_TIMEOUT_US;
      session_note_activity(&p);
      p.state_info.state = SPSEC_STATE_WAITING;
      p.state_info.last_event = 0;
      uint8_t ts[8];
      timer_get_timestamp(&p.timer, ts);
      uint64_t ticks = 0;
      for (int b = 7; b >= 0; b--)
        ticks = (ticks << 8) | ts[b];
      ticks = (jumps[i] < 0 && ticks < (uint64_t)-jumps[i]) ? 0 : (uint64_t)((int64_t)ticks + jumps[i]);
      for (int b = 0; b < 8; b++)
        ts[b] = (uint8_t)(ticks >> (8 * b));
      CHECK(timer_set_timestamp(&p.timer, ts) == 0, "Case 4b: timer set to the network time");
      spsec_ret_t ret = check_session_timeout(&p);
      CHECK(ret == SPSEC_SUCCESS, "Case 4b: session survives a time synchronization");
      CHECK(p.session.active == true, "Case 4b: session.active stays true");
      CHECK(p.state_info.last_event != SPSEC_SESS_TIMEOUT, "Case 4b: no SESS_TIMEOUT");
    }
  }

  // The default is 1 s between two Client requests (SPsec302 v1.42 §6.1).
  CHECK(DEFAULT_SESSION_TIMEOUT_US == 1000000ULL, "default server session timeout is 1 s");

  // Case 5: Counter check accepts only the next shared counter value
  p.session.cnt = 0x000001FF;
  {
    CHECK(session_counter_is_next(&p, 0x00), "Case 5: 0x1FF + 1 -> LSB 0x00 accepted");
    CHECK(!session_counter_is_next(&p, 0xFF), "Case 5: current value rejected");
    CHECK(!session_counter_is_next(&p, 0x01), "Case 5: skipped value rejected");
  }

  // Case 6: Ending the session on an authentication failure
  p.session.active = true;
  p.state_info.state = SPSEC_STATE_CONFIGURATION;
  p.write_accum.active = true;
  p.write_accum.len = 3;
  {
    participant_end_session(&p, SPSEC_SESS_KEY_AUTH_FAILURE);
    CHECK(p.session.active == false, "Case 6: session ended");
    CHECK(p.state_info.last_event == SPSEC_SESS_KEY_AUTH_FAILURE,
          "Case 6: SESS_KEY_AUTH_FAILURE (0x5E05) recorded");
    CHECK(p.state_info.state == SPSEC_STATE_WAITING, "Case 6: left CONFIGURATION");
    CHECK(p.write_accum.active == false && p.write_accum.len == 0,
          "Case 6: partial register write dropped");
  }

  destroy_test_participant(&p);

  if (g_failures) {
    fprintf(stderr, "\n%d session_timeout check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All session_timeout checks passed.\n");
  return 0;
}
