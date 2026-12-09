#!/usr/bin/env bash

#
# Copyright (c) 2026
#
# Hochschule Offenburg, University of Applied Sciences
# Institute for reliable Embedded Systems
# and Communications Electronic (ivESK)
#
# This file is licensed as described in the "LICENSE" file
# included within the root folder of this work.
#

# Wrapper of tests/send_message.py: locates the Python configurator (optional, needed for --probe/--setup) and exports
# it. Usage: tests/send_message.sh [send_message.py options]   (--help lists them)
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONFIGURATOR_OPTIONAL=1
source "$REPO_ROOT/tests/configurator_env.sh"
export SPSEC_CONFIGURATOR_SRC="$CONFIGURATOR_SRC"
exec python3 "$SCRIPT_DIR/send_message.py" "$@"
