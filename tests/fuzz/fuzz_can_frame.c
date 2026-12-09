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

// libFuzzer target: untrusted CAN frame (4 bytes ID LE, 1 byte length, up to 64 data bytes) parsed and freed,
// so ASan/LSan catch parser overflows and leaks. Build: cmake -DSPSEC_FUZZ=ON with clang (see CMakeLists.txt).

#include "messages.h"
#include "spsec_common.h"
#include "spsec_protocol_can.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int configured;
  if (!configured) {
    configure_logging("CRITICAL");
    configured = 1;
  }
  if (size < 5)
    return 0;
  CanFrame frame;
  memset(&frame, 0, sizeof(frame));
  frame.can_id = ((uint32_t)data[0] | (uint32_t)data[1] << 8 | (uint32_t)data[2] << 16 |
                  (uint32_t)data[3] << 24) & 0x1FFFFFFFu;
  size_t n = size - 5 < sizeof(frame.data) ? size - 5 : sizeof(frame.data);
  frame.len = data[4] <= n ? data[4] : (uint8_t)n;
  memcpy(frame.data, data + 5, n);
  uint8_t arb[4] = {(uint8_t)frame.can_id, (uint8_t)(frame.can_id >> 8), (uint8_t)(frame.can_id >> 16),
                    (uint8_t)(frame.can_id >> 24)};
  SPsecMessage *msg_ptr = can_protocol_parse_received_frame(frame.can_id, arb, &frame);
  if (msg_ptr)
    spsecmessage_dispose(msg_ptr);
  return 0;
}
