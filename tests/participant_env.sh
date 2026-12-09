# Sourced by the end-to-end scripts in tests/ (not run on its own)
# Sets E2E_LINUX_DIR, REPO_ROOT (PARTICIPANT_SRC or this checkout), SCRIPT_DIR, CONFIGURATOR_SRC and CONFIGURATOR_DIR
E2E_LINUX_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${PARTICIPANT_SRC:-${SPSEC_PARTICIPANT_DIR:-$(cd "$E2E_LINUX_DIR/.." && pwd)}}"
SCRIPT_DIR="$REPO_ROOT/tests"
# ASCON in the configurator needs the wolfSSL library of the participant's wolfSSL build
if [[ -z "${WOLFSSL_LIB_PATH:-}" && -f "$REPO_ROOT/build/external/wolfssl/libwolfssl.so" ]]; then
  export WOLFSSL_LIB_PATH="$REPO_ROOT/build/external/wolfssl/libwolfssl.so"
fi
source "$E2E_LINUX_DIR/configurator_env.sh"
