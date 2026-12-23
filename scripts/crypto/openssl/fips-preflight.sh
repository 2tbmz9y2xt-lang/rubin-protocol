#!/usr/bin/env bash
set -euo pipefail

# fips-preflight.sh
#
# Purpose:
# - Provide a deterministic, reproducible check for "FIPS-only mode" readiness.
# - This does NOT claim FIPS validation; it only checks that the OpenSSL runtime can load the
#   `fips` provider module and that required algorithms are visible through that provider.
#
# Inputs (env):
# - RUBIN_OPENSSL_FIPS_MODE:
#     - off   (default): print summary only, exit 0
#     - ready: attempt to load fips provider, but do not fail if unavailable
#     - only : require fips provider + ML-DSA baseline capability, otherwise exit non-zero
#   Surrounding Unicode whitespace and ASCII case are ignored. Unset or empty means off.
#   Any other value exits 1 before the first OpenSSL call.
#
# Expected usage:
#   scripts/dev-env.sh -- scripts/crypto/openssl/fips-preflight.sh
#

# Print the mode as off, ready or only, or fail on any other value. Trims leading and trailing
# Unicode White_Space, matched as UTF-8 bytes in the C locale, and folds ASCII case.
# Call it in a command substitution so that LC_ALL stays unchanged for the caller.
# scripts/dev-env.sh has the same function, because each script also runs without the other.
normalize_fips_mode() {
  local value="$1" before="" space
  LC_ALL=C
  while [[ "${value}" != "${before}" ]]; do
    before="${value}"
    for space in $'\t' $'\n' $'\v' $'\f' $'\r' ' ' $'\xC2\x85' $'\xC2\xA0' $'\xE1\x9A\x80' \
      $'\xE2\x80\x80' $'\xE2\x80\x81' $'\xE2\x80\x82' $'\xE2\x80\x83' $'\xE2\x80\x84' $'\xE2\x80\x85' \
      $'\xE2\x80\x86' $'\xE2\x80\x87' $'\xE2\x80\x88' $'\xE2\x80\x89' $'\xE2\x80\x8A' \
      $'\xE2\x80\xA8' $'\xE2\x80\xA9' $'\xE2\x80\xAF' $'\xE2\x81\x9F' $'\xE3\x80\x80'; do
      value="${value#"${space}"}"
      value="${value%"${space}"}"
    done
  done
  case "${value}" in
    "" | [oO][fF][fF]) echo "off" ;;
    [rR][eE][aA][dD][yY]) echo "ready" ;;
    [oO][nN][lL][yY]) echo "only" ;;
    *)
      echo "ERROR: invalid RUBIN_OPENSSL_FIPS_MODE" >&2
      return 1
      ;;
  esac
}

MODE="$(normalize_fips_mode "${RUBIN_OPENSSL_FIPS_MODE:-}")" || exit 1
FIPS_CONF="${RUBIN_OPENSSL_CONF:-${OPENSSL_CONF:-}}"
FIPS_MODULES="${RUBIN_OPENSSL_MODULES:-${OPENSSL_MODULES:-}}"

if [[ -n "${FIPS_MODULES}" ]]; then
  export OPENSSL_MODULES="${FIPS_MODULES}"
fi
if [[ -n "${FIPS_CONF}" ]]; then
  export OPENSSL_CONF="${FIPS_CONF}"
fi

echo "[fips-preflight] mode=${MODE}"
echo "[fips-preflight] openssl=$(command -v openssl || echo missing)"
echo "[fips-preflight] OPENSSL_MODULES=${OPENSSL_MODULES:-(unset)}"
echo "[fips-preflight] OPENSSL_CONF=${OPENSSL_CONF:-(unset)}"
openssl version -a | sed -n '1,20p' || true
echo

echo "[fips-preflight] providers(active):"
openssl list -providers || true
echo

if [[ "${MODE}" == "off" ]]; then
  exit 0
fi

echo "[fips-preflight] trying to load provider=fips..."
if ! openssl list -providers -provider fips >/dev/null 2>&1; then
  if [[ "${MODE}" == "only" ]]; then
    echo "ERROR: OpenSSL cannot load provider=fips (module missing or misconfigured)." >&2
    echo "Hint: set OPENSSL_MODULES / OPENSSL_CONF (see scripts/dev-env.sh overrides)." >&2
    exit 1
  fi
  echo "WARN: provider=fips not available (ok in mode=ready)." >&2
  exit 0
fi

echo "[fips-preflight] providers(with fips):"
openssl list -providers -provider fips || true
echo

echo "[fips-preflight] signature algos in provider=fips (ML-DSA baseline filter):"
openssl list -signature-algorithms -provider fips 2>/dev/null | grep -Eai 'ml-dsa|mldsa' || true
echo

if [[ "${MODE}" == "only" ]]; then
  # Require at least one ML-DSA algorithm to be visible from fips provider.
  if ! openssl list -signature-algorithms -provider fips 2>/dev/null | grep -Eai 'ml-dsa|mldsa' >/dev/null; then
    echo "ERROR: ML-DSA not visible via provider=fips." >&2
    exit 1
  fi
  if ! openssl list -signature-algorithms -propquery 'fips=yes' 2>/dev/null | grep -Eai 'ml-dsa|mldsa' >/dev/null; then
    echo "ERROR: ML-DSA not fetchable with propquery=fips=yes." >&2
    exit 1
  fi
fi

echo "OK: fips-preflight passed for mode=${MODE}"
