#!/usr/bin/env bash
set -euo pipefail

#
# dev-env.sh
#
# Purpose:
# - Make local runs reproducible in macOS/Homebrew environments where Codex sessions may start
#   with a minimal PATH (missing /opt/homebrew/bin).
# - Provide a single, project-standard way to run commands with required toolchains available.
#
# Usage:
#   # Print environment summary + tool versions (exits 0/1)
#   scripts/dev-env.sh
#
#   # Run a command with fixed PATH and basic toolchain checks
#   scripts/dev-env.sh -- <command> [args...]
#

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Go-only profile usage: scripts/dev-env.sh --go -- <command> [args...]
# Clear inherited profile variables and RUBIN_DEV_ENV_FIPS_MODE before adapting the leading --go prefix.
unset RUBIN_GO_ONLY RUBIN_DEV_ENV_PROFILE RUBIN_DEV_ENV_FIPS_MODE
RUBIN_DEV_ENV_PROFILE="dual"
if [[ "${1:-}" == "--go" ]]; then
  if [[ $# -ge 3 && "${2:-}" == "--" && -n "${3:-}" ]]; then
    RUBIN_DEV_ENV_PROFILE="go"
    export RUBIN_GO_ONLY=1
    unset RUBIN_P2P_INTEROP
    shift
  else
    RUBIN_DEV_ENV_PROFILE="invalid"
    set -- "--"
  fi
fi

# Print the mode as off, ready or only, or fail on any other value. Trims leading and trailing
# Unicode White_Space, matched as UTF-8 bytes in the C locale, and folds ASCII case.
# Call it in a command substitution so that LC_ALL stays unchanged for the caller.
# scripts/crypto/openssl/fips-preflight.sh has the same function, because each script also runs without the other.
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

# Refuse an invalid mode before any OpenSSL selection, tool check or dispatch.
RUBIN_DEV_ENV_FIPS_MODE="$(normalize_fips_mode "${RUBIN_OPENSSL_FIPS_MODE:-}")" || exit 1

# Normalize HOME in non-interactive shells (some runners start with HOME=/var/root
# or another unwritable path even when uid != 0).
if [[ "$(id -u)" != "0" ]]; then
  # Prefer UID-based lookup (works even when $HOME is wrong), with a safe fallback.
  real_home=""
  if command -v python3 >/dev/null 2>&1; then
    real_home="$(python3 - <<'PY' 2>/dev/null || true
import os
import pwd

try:
  print(pwd.getpwuid(os.getuid()).pw_dir)
except Exception:
  pass
PY
)"
  fi
  if [[ -z "${real_home}" ]]; then
    user_name="$(id -un 2>/dev/null || true)"
    if [[ -n "${user_name}" ]]; then
      real_home="$(eval echo "~${user_name}" 2>/dev/null || true)"
    fi
  fi
  if [[ -z "${HOME:-}" || "${HOME:-}" == "/var/root" || ! -d "${HOME:-/nonexistent}" || ! -w "${HOME:-/nonexistent}" ]]; then
    if [[ -n "${real_home}" && -d "${real_home}" && -w "${real_home}" ]]; then
      export HOME="${real_home}"
    fi
  fi
fi

prepend_path_if_exists() {
  local dir="$1"
  if [[ -d "$dir" ]]; then
    case ":${PATH}:" in
      *":${dir}:"*) ;;
      *) PATH="${dir}:${PATH}" ;;
    esac
  fi
}

# Homebrew defaults
prepend_path_if_exists "/opt/homebrew/bin"
prepend_path_if_exists "/usr/local/bin"
# Lean/Elan toolchain (lake/lean may be installed only here).
prepend_path_if_exists "${HOME}/.elan/bin"
if [[ "${RUBIN_DEV_ENV_PROFILE}" == "dual" ]]; then
  # Rust toolchain in non-login shells.
  prepend_path_if_exists "${HOME}/.cargo/bin"
fi

export PATH

# Avoid Go cache permission drift across agent sessions.
export GOCACHE="${GOCACHE:-$HOME/.cache/go-build}"
mkdir -p "$GOCACHE" >/dev/null 2>&1 || true

# Reduce flaky Go builds that try to stamp VCS metadata in non-standard worktrees.
if [[ "${GOFLAGS:-}" != *"-buildvcs=false"* ]]; then
  export GOFLAGS="${GOFLAGS:-} -buildvcs=false"
fi

use_openssl_prefix() {
  local prefix="$1"
  prepend_path_if_exists "${prefix}/bin"
  export OPENSSL_DIR="${prefix}"
  local rubin_pkg_paths=() joined_pkg_paths
  if [[ -d "${prefix}/lib64/pkgconfig" ]]; then
    rubin_pkg_paths+=("${prefix}/lib64/pkgconfig")
  fi
  if [[ -d "${prefix}/lib/pkgconfig" ]]; then
    rubin_pkg_paths+=("${prefix}/lib/pkgconfig")
  fi
  if [[ ${#rubin_pkg_paths[@]} -gt 0 ]]; then
    joined_pkg_paths="$(IFS=:; echo "${rubin_pkg_paths[*]}")"
    export PKG_CONFIG_PATH="${joined_pkg_paths}${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
  fi
  local rubin_lib_paths=() joined_lib_paths dir
  for dir in "${prefix}/lib64" "${prefix}/lib"; do
    if [[ -d "${dir}" ]]; then
      rubin_lib_paths+=("${dir}")
    fi
  done
  if [[ ${#rubin_lib_paths[@]} -gt 0 ]]; then
    joined_lib_paths="$(IFS=:; echo "${rubin_lib_paths[*]}")"
    export LD_LIBRARY_PATH="${joined_lib_paths}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
  fi
  if [[ -d "${prefix}/lib/ossl-modules" ]]; then
    export OPENSSL_MODULES="${prefix}/lib/ossl-modules"
  elif [[ -d "${prefix}/lib64/ossl-modules" ]]; then
    export OPENSSL_MODULES="${prefix}/lib64/ossl-modules"
  fi
}

pinned_openssl_version() {
  local file="${REPO_ROOT}/scripts/crypto/openssl/VERSION" line=""
  [[ -f "${file}" && -r "${file}" ]] || return 1
  IFS= read -r line <"${file}" || true
  printf '%s\n' "${line}" | cmp -s - "${file}" || return 1
  [[ "${line}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  printf '%s' "${line}"
}

# A warning must never change the exit status, even when stderr is closed.
warn_pinned_openssl() {
  echo "WARNING: $1; falling back to the default OpenSSL selection$2" >&2 || true
}

# Built: bin/openssl is a regular executable file, ssl/openssl-fips.cnf a file, and lib or lib64 holds an ossl-modules directory.
pinned_bundle_built() {
  local prefix="$1"
  [[ -f "${prefix}/bin/openssl" && -x "${prefix}/bin/openssl" && -f "${prefix}/ssl/openssl-fips.cnf" ]] || return 1
  [[ -d "${prefix}/lib/ossl-modules" || -d "${prefix}/lib64/ossl-modules" ]]
}

select_pinned_openssl() {
  local version prefix
  if ! version="$(pinned_openssl_version)"; then
    warn_pinned_openssl "scripts/crypto/openssl/VERSION is unusable" ""
    return 0
  fi
  prefix="${HOME}/.cache/rubin-openssl/bundle-${version}"
  if pinned_bundle_built "${prefix}"; then
    use_openssl_prefix "${prefix}"
  else
    warn_pinned_openssl "pinned OpenSSL bundle not built: ${prefix}" ". Run: bash scripts/crypto/openssl/build-openssl-bundle.sh"
  fi
}

select_openssl() {
  # Optional override for CI / Linux / Windows dev envs where we bring our own OpenSSL bundle.
  # Example:
  #   RUBIN_OPENSSL_PREFIX="$HOME/.cache/rubin-openssl/bundle-$(cat scripts/crypto/openssl/VERSION)" scripts/dev-env.sh -- openssl version -a
  if [[ -n "${RUBIN_OPENSSL_PREFIX:-}" ]]; then
    if [[ -x "${RUBIN_OPENSSL_PREFIX}/bin/openssl" ]]; then
      use_openssl_prefix "${RUBIN_OPENSSL_PREFIX}"
    else
      echo "ERROR: RUBIN_OPENSSL_PREFIX is set but missing bin/openssl: ${RUBIN_OPENSSL_PREFIX}" >&2
      return 1
    fi
  fi

  # Default: the bundle selected by scripts/crypto/openssl/VERSION, when it is built.
  if [[ -z "${RUBIN_OPENSSL_PREFIX+set}" && -z "${OPENSSL_DIR+set}" ]]; then
    select_pinned_openssl
  fi

  # Prefer Homebrew OpenSSL@3 to avoid macOS LibreSSL default.
  # This is required by the normative non-consensus profile:
  #   spec/RUBIN_CRYPTO_BACKEND_PROFILE.md (OpenSSL 3.5+).
  if [[ -z "${OPENSSL_DIR:-}" ]]; then
    if [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
      prepend_path_if_exists "/opt/homebrew/opt/openssl@3/bin"
      export OPENSSL_DIR="/opt/homebrew/opt/openssl@3"
      export PKG_CONFIG_PATH="/opt/homebrew/opt/openssl@3/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
      if [[ -d "/opt/homebrew/opt/openssl@3/lib/ossl-modules" ]]; then
        export OPENSSL_MODULES="/opt/homebrew/opt/openssl@3/lib/ossl-modules"
      fi
    elif [[ -x "/usr/local/opt/openssl@3/bin/openssl" ]]; then
      prepend_path_if_exists "/usr/local/opt/openssl@3/bin"
      export OPENSSL_DIR="/usr/local/opt/openssl@3"
      export PKG_CONFIG_PATH="/usr/local/opt/openssl@3/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
      if [[ -d "/usr/local/opt/openssl@3/lib/ossl-modules" ]]; then
        export OPENSSL_MODULES="/usr/local/opt/openssl@3/lib/ossl-modules"
      fi
    fi
  fi

  # Optional explicit overrides (useful for FIPS module bring-up).
  if [[ -n "${RUBIN_OPENSSL_MODULES:-}" ]]; then
    export OPENSSL_MODULES="${RUBIN_OPENSSL_MODULES}"
  fi
  if [[ -n "${RUBIN_OPENSSL_CONF:-}" ]]; then
    export OPENSSL_CONF="${RUBIN_OPENSSL_CONF}"
  fi

  # FIPS-mode convenience for bundle users:
  # if mode=only and explicit overrides are not set, auto-wire bundle FIPS config.
  if [[ "${RUBIN_DEV_ENV_FIPS_MODE}" == "only" ]]; then
    if [[ -z "${OPENSSL_CONF:-}" && -n "${OPENSSL_DIR:-}" && -f "${OPENSSL_DIR}/ssl/openssl-fips.cnf" ]]; then
      export OPENSSL_CONF="${OPENSSL_DIR}/ssl/openssl-fips.cnf"
    fi
    if [[ -z "${OPENSSL_MODULES:-}" && -n "${OPENSSL_DIR:-}" && -d "${OPENSSL_DIR}/lib/ossl-modules" ]]; then
      export OPENSSL_MODULES="${OPENSSL_DIR}/lib/ossl-modules"
    elif [[ -z "${OPENSSL_MODULES:-}" && -n "${OPENSSL_DIR:-}" && -d "${OPENSSL_DIR}/lib64/ossl-modules" ]]; then
      export OPENSSL_MODULES="${OPENSSL_DIR}/lib64/ossl-modules"
    fi
  fi
}

select_openssl

need_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: missing required tool in PATH: ${cmd}" >&2
    return 1
  fi
}

maybe_cmd() {
  local cmd="$1"
  if command -v "$cmd" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

print_versions() {
  echo "repo_root: ${REPO_ROOT}"
  echo "PATH: ${PATH}"
  if [[ -n "${OPENSSL_DIR:-}" ]]; then
    echo "OPENSSL_DIR: ${OPENSSL_DIR}"
  fi
  if [[ -n "${OPENSSL_MODULES:-}" ]]; then
    echo "OPENSSL_MODULES: ${OPENSSL_MODULES}"
  fi
  if [[ -n "${OPENSSL_CONF:-}" ]]; then
    echo "OPENSSL_CONF: ${OPENSSL_CONF}"
  fi
  if [[ -n "${PKG_CONFIG_PATH:-}" ]]; then
    echo "PKG_CONFIG_PATH: ${PKG_CONFIG_PATH}"
  fi
  echo

  echo "git: $(git --version 2>/dev/null || echo 'missing')"
  echo "python3: $(python3 --version 2>/dev/null || echo 'missing')"
  echo "node: $(node --version 2>/dev/null || echo 'missing')"
  echo "npm: $(npm --version 2>/dev/null || echo 'missing')"
  echo "go: $(go version 2>/dev/null || echo 'missing')"
  echo "rustc: $(rustc --version 2>/dev/null || echo 'missing')"
  echo "cargo: $(cargo --version 2>/dev/null || echo 'missing')"
  echo "openssl: $(openssl version 2>/dev/null || echo 'missing')"
  if maybe_cmd gh; then
    echo "gh: $(gh --version 2>/dev/null | head -n 1 || echo 'present')"
  else
    echo "gh: missing (ok unless opening PRs from CLI)"
  fi

  if maybe_cmd elan; then
    echo "elan: $(elan --version 2>/dev/null || echo 'missing')"
  else
    echo "elan: missing (ok unless running formal/Lean locally)"
  fi
  if maybe_cmd lake; then
    echo "lake: $(lake --version 2>/dev/null || echo 'missing')"
  else
    echo "lake: missing (ok unless running formal/Lean locally)"
  fi
}

check_required() {
  need_cmd git
  need_cmd python3
  need_cmd node
  need_cmd npm
  need_cmd go
  if [[ "${RUBIN_DEV_ENV_PROFILE}" == "dual" ]]; then
    need_cmd cargo
    need_cmd rustc
  fi
  need_cmd openssl
  need_cmd pkg-config
}

run_fips_only_guard() {
  if [[ "${RUBIN_DEV_ENV_FIPS_MODE}" != "only" ]]; then
    return 0
  fi
  if [[ "${RUBIN_OPENSSL_SKIP_FIPS_GUARD:-0}" == "1" ]]; then
    return 0
  fi

  local preflight="${REPO_ROOT}/scripts/crypto/openssl/fips-preflight.sh"
  if [[ ! -x "${preflight}" ]]; then
    echo "ERROR: RUBIN_OPENSSL_FIPS_MODE=only requires executable preflight: ${preflight}" >&2
    return 1
  fi

  # Prevent recursion when preflight itself is the target command.
  if [[ "${1:-}" == "${preflight}" || "${1:-}" == "scripts/crypto/openssl/fips-preflight.sh" ]]; then
    return 0
  fi

  echo "[dev-env] enforcing FIPS-only runtime guard via fips-preflight.sh"
  "${preflight}"
}

if [[ "${1:-}" == "--" ]]; then
  shift
  if [[ $# -eq 0 ]]; then
    echo "ERROR: dev-env.sh: missing command after --" >&2
    exit 2
  fi
  check_required
  run_fips_only_guard "${1}"
  exec -- "$@"
fi

print_versions
check_required
run_fips_only_guard
echo
echo "OK: dev env looks usable. Tip: scripts/dev-env.sh -- <cmd>"
