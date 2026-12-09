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

/** @file test_timesync_refresh.c
 * @brief Sync timeout (SPsec201 §6.6, SPsec302 §6.6.1): 2.5x Sync cycle without broadcast is a Warning event. */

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

  // 1. Within the Sync timeout: nothing reported
  setup_secure(&p);
  CHECK(participant_check_sync_timeout(&p) == 0, "1: no report within the timeout");
  CHECK(p.state_info.state == SPSEC_STATE_SECURE, "1: stays SECURE");

  // 2. Timeout elapsed: SNC_REFR_TIMEOUT, WARNING, still synchronized
  p.timesync.sync_timeout_us = 1;
  usleep(2000);
  CHECK(participant_check_sync_timeout(&p) == 1, "2: timeout reported");
  CHECK(p.state_info.last_event == SPSEC_SYNC_REFR_TIMEOUT, "2: SNC_REFR_TIMEOUT (FE0Fh)");
  CHECK(p.state_info.state == SPSEC_STATE_WARNING, "2: SECURE -> WARNING");
  CHECK(p.timesync.is_synchronized, "2: synchronization is kept (no forced abort)");

  // 3. Re-armed: not reported again immediately
  p.timesync.sync_timeout_us = 25000000ULL;
  CHECK(participant_check_sync_timeout(&p) == 0, "3: re-armed after the report");

  // 3b. A second timeout while in Warning: Security Abort to Waiting
  p.timesync.sync_timeout_us = 1;
  usleep(2000);
  CHECK(participant_check_sync_timeout(&p) == 1, "3b: second timeout reported");
  CHECK(p.state_info.state == SPSEC_STATE_WAITING, "3b: WARNING -> WAITING (SPsec302 v1.42 §6.6.1)");
  timer_destroy(&p.timer);

  // 3c. Hold expiry with authenticated traffic but the Sync service still lost:
  //     no Events Clear, Security Abort to Waiting (SPsec201 §2.2.3.2, §6.6)
  setup_secure(&p);
  p.timesync.sync_timeout_us = 1;
  usleep(2000);
  CHECK(participant_check_sync_timeout(&p) == 1 && p.state_info.state == SPSEC_STATE_WARNING,
        "3c: Sync lost -> WARNING");
  CHECK(p.timesync.sync_lost, "3c: sync_lost set");
  p.warning_state.frame_authenticated = true;
  p.warning_state.hold_time_us = 0;
  participant_check_warning_state_hold_time(&p);
  CHECK(p.state_info.state == SPSEC_STATE_WAITING, "3c: hold expiry with Sync lost -> WAITING");
  timer_destroy(&p.timer);

  // 4. The Sync role and unsynchronized participants are not checked
  setup_secure(&p);
  p.timesync.sync_timeout_us = 1;
  usleep(2000);
  p.timesync.is_role_authority = true;
  CHECK(participant_check_sync_timeout(&p) == 0, "4: Sync role does not monitor itself");
  p.timesync.is_role_authority = false;
  p.timesync.is_synchronized = false;
  CHECK(participant_check_sync_timeout(&p) == 0, "4: not checked before synchronization");
  p.timesync.is_synchronized = true;
  p.timesync.sync_timeout_us = 0;
  CHECK(participant_check_sync_timeout(&p) == 0, "4: timeout 0 disables the check");
  timer_destroy(&p.timer);

  if (g_failures) {
    fprintf(stderr, "\n%d timesync_refresh check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All timesync_refresh checks passed.\n");
  return 0;
}
