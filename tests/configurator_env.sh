# Sourced by scripts using the Python configurator (spsec_configurator); set REPO_ROOT first.
# Lookup: SPSEC_CONFIGURATOR_SRC, submodule, sibling; sets CONFIGURATOR_SRC/DIR, else exit 2 (CONFIGURATOR_OPTIONAL=1).
if [[ -n "${SPSEC_CONFIGURATOR_SRC:-}" ]]; then
  CONFIGURATOR_SRC="$SPSEC_CONFIGURATOR_SRC"
elif [[ -d "$REPO_ROOT/canopens_configurator_python/src/spsec_configurator" ]]; then
  CONFIGURATOR_SRC="$REPO_ROOT/canopens_configurator_python/src"
else
  CONFIGURATOR_SRC="$(cd "$REPO_ROOT/.." && pwd)/canopens_configurator_python/src"
fi
CONFIGURATOR_DIR="$(dirname "$CONFIGURATOR_SRC")"
for _arg in "$@"; do   # a sourced file sees the caller's arguments: --help works without the library
  case "$_arg" in -h|--help) CONFIGURATOR_OPTIONAL=1 ;; esac
done
unset _arg
if [[ ! -d "$CONFIGURATOR_SRC/spsec_configurator" && "${CONFIGURATOR_OPTIONAL:-0}" != 1 ]]; then
  echo "ERROR: the Python configurator was not found at $CONFIGURATOR_SRC" >&2
  echo "       git submodule update --init canopens_configurator_python, or set SPSEC_CONFIGURATOR_SRC to its src/ directory" >&2
  exit 2
fi
