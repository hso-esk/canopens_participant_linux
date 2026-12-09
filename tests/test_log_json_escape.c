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

/** @file test_log_json_escape.c
 * @brief JSON log lines escape quotes, backslashes and control characters in message and logger name. */

#define _POSIX_C_SOURCE 200809L
#include "spsec_common.h"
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

int main(void) {
  char path[] = "/tmp/spsec_json_log_XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return 1;
  close(fd);

  configure_logging("INFO");
  configure_logging_file(path, 0, 0);
  configure_logging_structured(true);
  log_message(LOG_LEVEL_INFO, "na\"me", "id=%s n=%d", "x\",\"level\":\"INFO\\\n", 7);
  configure_logging_structured(false);
  logging_cleanup();

  char buf[1024] = {0};
  FILE *f = fopen(path, "r");
  size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
  buf[n] = '\0';
  if (f)
    fclose(f);
  unlink(path);

  /* one line only: the newline of the argument is escaped */
  CHECK(strchr(buf, '\n') == strrchr(buf, '\n'), "exactly one newline (the line end)");
  CHECK(strstr(buf, "\"logger\":\"na\\\"me\"") != NULL, "logger name escaped");
  CHECK(strstr(buf, "id=x\\\",\\\"level\\\":\\\"INFO\\\\\\u000a n=7\"}") != NULL,
        "message argument escaped, no injected field");
  if (g_failures) {
    fprintf(stderr, "line: %s\n", buf);
    return 1;
  }
  printf("log JSON escape checks passed.\n");
  return 0;
}
