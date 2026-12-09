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
# Runs the paper-design checks (journal paper v2.2 design, see README.md):
#   1. CBMC nonce uniqueness, plus three mutations that must FAIL
#   2. CryptoVerif data plane, plus two mutations that must NOT prove
#   3. exact recomputation and Monte Carlo of the Sync restart bound
# Exit code 0 only if every check behaves as expected.
set -u
cd "$(dirname "$0")"
fail=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

CBMC=${CBMC:-cbmc}
if command -v "$CBMC" >/dev/null; then
  echo "== cbmc nonce_uniqueness_proof.c"
  out=$("$CBMC" nonce_uniqueness_proof.c --bounds-check --pointer-check \
    --unwind 17 --unwinding-assertions 2>&1)
  grep -E '^\*\* [0-9]+ of|^VERIFICATION' <<<"$out"
  grep -q '^VERIFICATION SUCCESSFUL' <<<"$out" || fail=1
  for m in -DMUT_DATA29 -DMUT_HB_MT=7 -DMUT_ID8; do
    out=$("$CBMC" nonce_uniqueness_proof.c "$m" --bounds-check \
      --pointer-check --unwind 17 --unwinding-assertions 2>&1)
    if grep -q '^VERIFICATION FAILED' <<<"$out"; then
      echo "   mutation $m: fails as expected"
    else
      echo "   mutation $m: UNEXPECTEDLY PASSES"; fail=1
    fi
  done
else
  echo "== cbmc: not found (skipping)"
fi

CRYPTOVERIF=${CRYPTOVERIF:-cryptoverif}
CRYPTOVERIF_LIB=${CRYPTOVERIF_LIB:-/opt/cryptoverif/default}
if command -v "$CRYPTOVERIF" >/dev/null && [ -f "$CRYPTOVERIF_LIB.ocvl" ]; then
  echo "== cryptoverif data_plane_computational.ocv"
  out=$("$CRYPTOVERIF" -lib "$CRYPTOVERIF_LIB" data_plane_computational.ocv 2>&1)
  grep -E '^RESULT (Proved|Could)|All queries proved' <<<"$out" | cut -c1-200
  grep -q 'All queries proved' <<<"$out" || fail=1
  # mutation 1: sender no longer refuses a reused nonce
  awk '/find us <= NS suchthat defined\(n\[us\], c\[us\]\)/{skip=2} skip>0{skip--; next} {print}' \
    data_plane_computational.ocv > "$tmp/mut_noncereuse.ocv"
  # mutation 2: injective agreement (replay inside the window breaks it)
  sed 's/  event(Accepted(e, n, d, m)) ==> event(Sent(e, n, d, m))\./  inj-event(Accepted(e, n, d, m)) ==> inj-event(Sent(e, n, d, m))./' \
    data_plane_computational.ocv > "$tmp/mut_injective.ocv"
  for m in mut_noncereuse mut_injective; do
    out=$("$CRYPTOVERIF" -lib "$CRYPTOVERIF_LIB" "$tmp/$m.ocv" 2>&1)
    if grep -q '^RESULT Could not prove' <<<"$out"; then
      echo "   $m: not provable, as expected"
    else
      echo "   $m: UNEXPECTEDLY PROVED"; fail=1
    fi
  done
else
  echo "== cryptoverif: not found or library missing (skipping)"
fi

echo "== sync_restart_bound.py"
python3 -I sync_restart_bound.py || fail=1

exit $fail
