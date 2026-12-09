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

/** @file test_sync_restart_recovery.c
 * @brief Security Abort (SPsec201 v1.38 §2.2.3.2): stale authentication plus security event gives Waiting. */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "participant.h"
#include "spsec_common.h"
#include "spsec_registers.h"
#include "timer.h"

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

static void setup_secure(Participant *p_ptr) {
  memset(p_ptr, 0, sizeof(*p_ptr));
  timer_init(&p_ptr->timer, 8);
  p_ptr->state_info.state = SPSEC_STATE_WAITING;
  p_ptr->warning_state.hold_time_us = 10000000ULL;
  p_ptr->timesync.sync_timeout_us = 25000000ULL;
  p_ptr->timesync.is_synchronized = true;
  p_ptr->timesync.last_successful = timer_get_current_time_us(&p_ptr->timer);
  participant_state_transition(p_ptr, SPSEC_EVENT_SECURITY_ESTABLISHED);
}

int main(void) {
  configure_logging("CRITICAL");
  Participant p;

  // 1. Failures while traffic keeps authenticating: stays in Warning
  setup_secure(&p);
  participant_handle_security_event(&p, SPSEC_SYNC_REFR_AUTH_FAILURE);
  CHECK(p.state_info.state == SPSEC_STATE_WARNING, "1: first failure -> WARNING");
  participant_note_frame_authenticated(&p);
  participant_handle_security_event(&p, SPSEC_SYNC_REFR_AUTH_FAILURE);
  CHECK(p.state_info.state == SPSEC_STATE_WARNING,
        "1: recent authenticated frame -> stays WARNING (no forced abort)");
  CHECK(p.timesync.is_synchronized, "1: still synchronized");
  timer_destroy(&p.timer);

  // 2. Sync role restarted: only unverifiable frames arrive. Once the last
  //    authentication is older than the hold time, the next event aborts.
  setup_secure(&p);
  p.warning_state.hold_time_us = 1000; // 1 ms
  participant_handle_security_event(&p, SPSEC_SYNC_REFR_AUTH_FAILURE);
  CHECK(p.state_info.state == SPSEC_STATE_WARNING, "2: first failure -> WARNING");
  usleep(5000);
  participant_handle_security_event(&p, SPSEC_SYNC_REFR_AUTH_FAILURE);
  CHECK(p.state_info.state == SPSEC_STATE_WAITING,
        "2: no authentication for longer than the hold time -> Security Abort");
  CHECK(!p.timesync.is_synchronized, "2: WAITING re-runs parameter authentication");
  CHECK(!p.state_info.alert_flag, "2: alert cleared on leaving WARNING");
  timer_destroy(&p.timer);

  // 3. Re-establishing security counts as a fresh authentication
  setup_secure(&p);
  p.warning_state.hold_time_us = 1000;
  usleep(5000);
  p.state_info.state = SPSEC_STATE_WAITING;
  participant_state_transition(&p, SPSEC_EVENT_SECURITY_ESTABLISHED);
  participant_handle_security_event(&p, SPSEC_SDP_AUTH_FAILURE);
  CHECK(p.state_info.state == SPSEC_STATE_WARNING,
        "3: first event after (re)establishing security only enters WARNING");
  timer_destroy(&p.timer);

  if (g_failures) {
    fprintf(stderr, "\n%d sync_restart_recovery check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All sync_restart_recovery checks passed.\n");
  return 0;
}
