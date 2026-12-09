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

/** @file test_sync_timestamp_persist.c
 * @brief SPsec302 v1.44 §2.11.1: Sync role stores a timestamp 120 min ahead, refreshes it every 60 min. */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "nvol_storage.h"
#include "participant.h"
#include "participant_storage.h"
#include "participant_timesync.h"
#include "spsec_common.h"
#include "utils_bytes.h"

#include <stdio.h>
#include <stdlib.h>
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

static uint64_t now_ticks(Participant *p) {
  uint8_t ts[8];
  timer_get_timestamp(&p->timer, ts);
  return bytes_to_u64_le(ts);
}

static uint64_t stored(void) {
  uint64_t v = 0;
  if (participant_storage_load_timestamp(&v) != 0)
    return 0;
  return v;
}

static void power_up(Participant *p, bool sync_role) {
  memset(p, 0, sizeof(*p));
  timer_init(&p->timer, 8);
  p->timesync.is_role_authority = sync_role;
}

int main(void) {
  configure_logging("CRITICAL");
  char dir[] = "/tmp/spsec_sync_persist_XXXXXX";
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 1;
  }
  CHECK(nvol_storage_init(dir, true) == 0, "storage init");

  Participant p;
  const uint64_t ahead = 120ULL * 60ULL * 10000ULL; // 120 min at 100 us/tick
  const uint64_t slack = 10000ULL;                  // 1 s

  // 1. Non-Sync participants store nothing
  power_up(&p, false);
  participant_sync_role_start_timer(&p);
  participant_sync_role_persist(&p);
  CHECK(stored() == 0, "1: non-Sync participant stores no resume value");
  timer_destroy(&p.timer);

  // 2. First start of the Sync role stores now + 120 min
  power_up(&p, true);
  participant_sync_role_start_timer(&p);
  uint64_t t0 = now_ticks(&p);
  CHECK(t0 >= 1 && t0 < slack, "2: first commissioning starts the timestamp at 1");
  uint64_t s0 = stored();
  CHECK(s0 >= t0 + ahead - slack && s0 <= t0 + ahead + slack,
        "2: stored resume value is 120 min ahead");

  // 3. No refresh before 60 min, refresh after
  participant_sync_role_persist(&p);
  CHECK(stored() == s0, "3: no refresh within 60 min");
  p.timesync.last_persist_us -= 61ULL * 60ULL * 1000000ULL;
  participant_sync_role_persist(&p);
  uint64_t t1 = now_ticks(&p);
  CHECK(stored() >= t1 + ahead - slack, "3: refreshed to 120 min ahead after 60 min");
  uint64_t before_restart = stored();
  uint64_t last_used = now_ticks(&p);
  timer_destroy(&p.timer);

  // 4. After a power cycle the Sync role resumes from the stored value,
  //    beyond every timestamp the previous run used
  power_up(&p, true);
  participant_sync_role_start_timer(&p);
  uint64_t resumed = now_ticks(&p);
  CHECK(resumed >= before_restart, "4: timer resumes from the stored value");
  CHECK(resumed > last_used, "4: resumed timestamp is beyond the previous run");
  CHECK(stored() >= resumed + ahead - slack, "4: new resume value stored at restart");
  timer_destroy(&p.timer);

  nvol_storage_cleanup();
  char cmd[600];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
  if (system(cmd) != 0)
    fprintf(stderr, "cleanup of %s failed\n", dir);

  if (g_failures) {
    fprintf(stderr, "\n%d sync_timestamp_persist check(s) FAILED\n", g_failures);
    return 1;
  }
  printf("All sync_timestamp_persist checks passed.\n");
  return 0;
}
