#!/usr/bin/env bash
set -euo pipefail

# Behavioral tests for scripts/dev-env.sh Go-only profile selection and dispatch.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEV_ENV="${REPO_ROOT}/scripts/dev-env.sh"
BASE_HOME="${HOME}"
BASE_PATH="${PATH}"

TMP_PARENT="$(cd -- "${TMPDIR:-/tmp}" && pwd -P)"
TMP_ROOT="$(mktemp -d "${TMP_PARENT%/}/rubin-go-ci-env-test.XXXXXX")"
COLD_HOME="${TMP_ROOT}/cold-home"
GOCACHE_DIR="${TMP_ROOT}/gocache"
RECORDER="${TMP_ROOT}/record-dispatch.sh"

cleanup() {
  local status=$? cleanup_status=0
  if [[ -n "${TMP_ROOT:-}" && -d "${TMP_ROOT}" && ! -L "${TMP_ROOT}" ]]; then
    case "${TMP_ROOT}" in
      "${TMP_PARENT%/}"/rubin-go-ci-env-test.*)
        if ! rm -rf -- "${TMP_ROOT}" 2>/dev/null; then
          chmod -R u+rwx -- "${TMP_ROOT}" 2>/dev/null || true
          rm -rf -- "${TMP_ROOT}" || cleanup_status=$?
        fi
        ;;
      *)
        cleanup_status=1
        ;;
    esac
  fi
  if (( status != 0 )); then
    exit "${status}"
  fi
  exit "${cleanup_status}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "${COLD_HOME}" "${GOCACHE_DIR}"
cat >"${RECORDER}" <<'EOF'
#!/usr/bin/env bash
printf 'ran\n' >> "$1"
EOF
chmod +x "${RECORDER}"

LAST_RC=0
LAST_OUT=""
LAST_ERR=""

fail() { echo "FAIL: $*" >&2; exit 1; }

assert_eq() {
  [[ "$1" == "$2" ]] || fail "$3: expected '$2', got '$1'"
}

assert_ne() {
  [[ "$1" != "$2" ]] || fail "$3: unexpected '$2'"
}

assert_contains() {
  [[ "$1" == *"$2"* ]] || fail "$3: missing '$2' in '$1'"
}

assert_not_contains() {
  [[ "$1" != *"$2"* ]] || fail "$3: unexpected '$2' in '$1'"
}

assert_file_absent() {
  [[ ! -e "$1" ]] || fail "$2: unexpected file '$1'"
}

assert_line_count() {
  local actual
  [[ -f "$1" ]] || fail "$3: missing file '$1'"
  actual="$(wc -l < "$1" | tr -d ' ')"
  assert_eq "${actual}" "$2" "$3"
}

build_cold_path() {
  local -a entries=()
  local entry kept=""
  IFS=':' read -r -a entries <<< "${BASE_PATH}"
  if [[ ${#entries[@]} -gt 0 ]]; then
    for entry in "${entries[@]}"; do
      [[ -n "${entry}" ]] || continue
      if [[ "${entry%/}" == "${BASE_HOME%/}/.cargo/bin" || -x "${entry}/cargo" || -x "${entry}/rustc" ]]; then
        continue
      fi
      kept="${kept:+${kept}:}${entry}"
    done
  fi
  printf '%s' "${kept}"
}

resolve_openssl_prefix() {
  local version candidate
  if [[ -n "${RUBIN_OPENSSL_PREFIX:-}" && -x "${RUBIN_OPENSSL_PREFIX}/bin/openssl" ]]; then
    printf '%s' "${RUBIN_OPENSSL_PREFIX}"
    return 0
  fi
  if [[ -n "${OPENSSL_DIR:-}" && -x "${OPENSSL_DIR}/bin/openssl" && -f "${OPENSSL_DIR}/ssl/openssl-fips.cnf" ]]; then
    printf '%s' "${OPENSSL_DIR}"
    return 0
  fi
  if [[ -r "${REPO_ROOT}/scripts/crypto/openssl/VERSION" ]]; then
    IFS= read -r version < "${REPO_ROOT}/scripts/crypto/openssl/VERSION" || true
    candidate="${BASE_HOME%/}/.cache/rubin-openssl/bundle-${version}"
    if [[ -x "${candidate}/bin/openssl" ]]; then
      printf '%s' "${candidate}"
      return 0
    fi
  fi
  fail "OpenSSL FIPS bundle prefix is unavailable"
}

host_has_rust() {
  local check_path="${BASE_PATH}"
  if [[ -d "${BASE_HOME%/}/.cargo/bin" ]]; then
    check_path="${BASE_HOME%/}/.cargo/bin:${check_path}"
  fi
  (PATH="${check_path}"; hash -r; command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1)
}

run_in_env() {
  local out_file="${TMP_ROOT}/last.out" err_file="${TMP_ROOT}/last.err"
  LAST_RC=0
  if env -i "$@" >"${out_file}" 2>"${err_file}"; then
    LAST_RC=0
  else
    LAST_RC=$?
  fi
  LAST_OUT="$(cat "${out_file}")"
  LAST_ERR="$(cat "${err_file}")"
}

run_with_env() {
  local home_dir="$1" path_val="$2" openssl_prefix="$3"
  shift 3
  run_in_env "HOME=${home_dir}" "PATH=${path_val}" "GOCACHE=${GOCACHE_DIR}" \
    "TMPDIR=${TMP_ROOT}" "RUBIN_OPENSSL_PREFIX=${openssl_prefix}" "$@"
}

run_cold_env() {
  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" "$@"
}

assert_usage_refusal() {
  local label="$1" sentinel="$2"
  shift 2
  run_cold_env "$@"
  assert_eq "${LAST_RC}" "2" "${label} exit status"
  assert_eq "${LAST_ERR}" "ERROR: dev-env.sh: missing command after --" "${label} stderr"
  assert_file_absent "${sentinel}" "${label} child dispatch"
}

hardcoded_tool_path() {
  local tool="$1" dir
  local -a dirs=(/opt/homebrew/bin /usr/local/bin)
  if [[ "${tool}" != "openssl" && -n "${HOST_OPENSSL_PREFIX:-}" ]]; then
    dirs+=("${HOST_OPENSSL_PREFIX%/}/bin")
  fi
  for dir in "${dirs[@]}"; do
    if [[ -f "${dir}/${tool}" && -x "${dir}/${tool}" ]]; then
      printf '%s' "${dir}/${tool}"
      return 0
    fi
  done
  return 1
}

resolve_tool_path() {
  local tool="$1" search_path="$2" resolved=""
  resolved="$(PATH="${search_path}"; hash -r; type -P "${tool}" 2>/dev/null || true)"
  [[ -n "${resolved}" ]] || fail "missing host tool for isolated PATH: ${tool}"
  printf '%s' "${resolved}"
}

make_isolated_bin_dir() {
  local dir="$1" omit_tools="$2" tool resolved
  case "${dir}" in
    "${TMP_ROOT}"/*) ;;
    *) fail "isolated bin dir must stay under TMP_ROOT: ${dir}" ;;
  esac
  rm -rf -- "${dir}"
  mkdir -p "${dir}"
  for tool in bash dirname id mkdir; do
    case " ${omit_tools} " in *" ${tool} "*) continue ;; esac
    resolved="$(resolve_tool_path "${tool}" "${COLD_PATH}:/usr/bin:/bin")"
    ln -s "${resolved}" "${dir}/${tool}"
  done
  for tool in git python3 node npm go openssl pkg-config; do
    case " ${omit_tools} " in *" ${tool} "*) continue ;; esac
    [[ ! -e "${dir}/${tool}" ]] || continue
    resolved="$(resolve_tool_path "${tool}" "${HOST_OPENSSL_PREFIX}/bin:${COLD_PATH}:/usr/bin:/bin")"
    ln -s "${resolved}" "${dir}/${tool}"
  done
}

run_isolated_dev_env() {
  local bin_dir="$1" omit_tools="$2"
  shift 2
  case " ${omit_tools} " in
    *" openssl "*)
      assert_file_absent "${TMP_ROOT}/absent-openssl-dir" "absent OpenSSL directory"
      run_with_env "${COLD_HOME}" "${bin_dir}" "" "OPENSSL_DIR=${TMP_ROOT}/absent-openssl-dir" "$@"
      ;;
    *)
      run_with_env "${COLD_HOME}" "${bin_dir}" "${HOST_OPENSSL_PREFIX}" "$@"
      ;;
  esac
}

test_go_profile_cold_home_and_exit_code() {
  run_cold_env "${DEV_ENV}" --go -- python3 -c 'import os; print(os.environ.get("RUBIN_GO_ONLY", "__UNSET__"))'
  assert_eq "${LAST_RC}" "0" "go profile cold-home exit status"
  assert_eq "${LAST_OUT}" "1" "go profile exported child marker"

  run_cold_env "${DEV_ENV}" --go -- bash -c 'exit 37'
  assert_eq "${LAST_RC}" "37" "go profile nonzero child exit status"

  run_cold_env "${DEV_ENV}" --go -- python3 -c 'import os; print(os.getppid())'
  assert_eq "${LAST_RC}" "0" "go profile exec replacement exit status"
  assert_eq "${LAST_OUT}" "$$" "go profile exec replacement parent pid"
}

test_go_profile_omits_cargo_bin_from_path() {
  local cargo_home cargo_bin
  if [[ -d "${BASE_HOME%/}/.cargo/bin" ]]; then
    cargo_home="${BASE_HOME%/}"
  else
    cargo_home="${TMP_ROOT}/probe-home"
    mkdir -p "${cargo_home}/.cargo/bin"
  fi
  cargo_bin="${cargo_home}/.cargo/bin"
  assert_not_contains ":${COLD_PATH}:" ":${cargo_bin}:" "initial cold PATH omits cargo bin"

  run_with_env "${cargo_home}" "${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" \
    "${DEV_ENV}" --go -- python3 -c 'import os; print(os.environ.get("PATH", ""))'
  assert_eq "${LAST_RC}" "0" "go profile warm-home exit status"
  assert_not_contains ":${LAST_OUT}:" ":${cargo_bin}:" "go profile child PATH omits cargo bin"
}

test_go_profile_unsets_p2p_interop() {
  local probe='import json, os; print(json.dumps([os.environ.get("RUBIN_GO_ONLY"), os.environ.get("RUBIN_P2P_INTEROP")]))'
  run_cold_env "RUBIN_P2P_INTEROP=1" "${DEV_ENV}" --go -- python3 -c "${probe}"
  assert_eq "${LAST_RC}" "0" "go profile interop=1 exit status"
  assert_eq "${LAST_OUT}" '["1", null]' "go profile unsets RUBIN_P2P_INTEROP=1"

  run_cold_env "RUBIN_P2P_INTEROP=" "${DEV_ENV}" --go -- python3 -c "${probe}"
  assert_eq "${LAST_RC}" "0" "go profile empty interop exit status"
  assert_eq "${LAST_OUT}" '["1", null]' "go profile unsets empty RUBIN_P2P_INTEROP"
}

test_go_profile_forwards_argv_exact() {
  local probe='import json, sys; print(json.dumps([[i, len(a), a] for i, a in enumerate(sys.argv[1:])]))'
  run_cold_env "${DEV_ENV}" --go -- python3 -c "${probe}" "two words" "--" ""
  assert_eq "${LAST_RC}" "0" "go profile argv forwarding exit status"
  assert_eq "${LAST_OUT}" '[[0, 9, "two words"], [1, 2, "--"], [2, 0, ""]]' "go profile argv forwarding elements"

  run_cold_env "${DEV_ENV}" --go -- python3 -c "${probe}" "--go" "--" ""
  assert_eq "${LAST_RC}" "0" "go profile trailing --go exit status"
  assert_eq "${LAST_OUT}" '[[0, 4, "--go"], [1, 2, "--"], [2, 0, ""]]' "go profile trailing --go elements"

  run_cold_env "${DEV_ENV}" -- python3 -c "${probe}" "--go"
  assert_eq "${LAST_RC}" "1" "dual dispatch with trailing --go refuses missing cargo"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "dual dispatch with trailing --go stderr"
}

test_dual_route_and_ambient_marker_refuse_missing_cargo() {
  local sentinel="${TMP_ROOT}/dual-cold-ran.log"
  run_cold_env "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "dual route missing-cargo exit status"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "dual route missing-cargo stderr"
  assert_file_absent "${sentinel}" "dual route missing-cargo child dispatch"

  run_cold_env "RUBIN_GO_ONLY=1" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "ambient RUBIN_GO_ONLY on dual route exit status"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient RUBIN_GO_ONLY on dual route stderr"
  assert_file_absent "${sentinel}" "ambient RUBIN_GO_ONLY dual child dispatch"

  run_cold_env "RUBIN_GO_ONLY=1" "${DEV_ENV}"
  assert_eq "${LAST_RC}" "1" "ambient RUBIN_GO_ONLY on summary exit status"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient RUBIN_GO_ONLY on summary stderr"

  run_cold_env "RUBIN_DEV_ENV_PROFILE=go" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "ambient RUBIN_DEV_ENV_PROFILE on dual route exit status"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient RUBIN_DEV_ENV_PROFILE on dual route stderr"
  assert_file_absent "${sentinel}" "ambient RUBIN_DEV_ENV_PROFILE dual child dispatch"

  run_cold_env "RUBIN_GO_ONLY=invalid" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "ambient invalid RUBIN_GO_ONLY on dual route exit status"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient invalid RUBIN_GO_ONLY on dual route stderr"
  assert_file_absent "${sentinel}" "ambient invalid RUBIN_GO_ONLY dual child dispatch"
}

test_malformed_go_forms_refuse_with_usage() {
  local sentinel="${TMP_ROOT}/malformed-go-ran.log"
  assert_usage_refusal "empty double-dash" "${sentinel}" "${DEV_ENV}" --
  assert_usage_refusal "bare --go" "${sentinel}" "${DEV_ENV}" --go
  assert_usage_refusal "--go command without separator" "${sentinel}" "${DEV_ENV}" --go "${RECORDER}" "${sentinel}"
  assert_usage_refusal "ambient marker with --go command" "${sentinel}" "RUBIN_GO_ONLY=1" "${DEV_ENV}" --go "${RECORDER}" "${sentinel}"
  assert_usage_refusal "repeated --go" "${sentinel}" "${DEV_ENV}" --go --go
  assert_usage_refusal "repeated --go before separator" "${sentinel}" "${DEV_ENV}" --go --go -- "${RECORDER}" "${sentinel}"
  assert_usage_refusal "empty command after --go --" "${sentinel}" "${DEV_ENV}" --go --
  assert_usage_refusal "empty string command after --go --" "${sentinel}" "${DEV_ENV}" --go -- ""
  assert_usage_refusal "empty string command with trailing arg" "${sentinel}" "${DEV_ENV}" --go -- "" "${RECORDER}" "${sentinel}"
}

test_invalid_openssl_prefix_precedes_usage_and_dispatch() {
  local bad_prefix="${TMP_ROOT}/missing-openssl-prefix" sentinel="${TMP_ROOT}/bad-prefix-ran.log"
  local expected_err="ERROR: RUBIN_OPENSSL_PREFIX is set but missing bin/openssl: ${bad_prefix}"

  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${bad_prefix}" "${DEV_ENV}" --go -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "invalid OpenSSL prefix dispatch exit status"
  assert_eq "${LAST_ERR}" "${expected_err}" "invalid OpenSSL prefix dispatch stderr"
  assert_file_absent "${sentinel}" "invalid OpenSSL prefix child dispatch"

  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${bad_prefix}" "${DEV_ENV}" --go
  assert_eq "${LAST_RC}" "1" "invalid OpenSSL prefix malformed-go exit status"
  assert_eq "${LAST_ERR}" "${expected_err}" "invalid OpenSSL prefix malformed-go stderr"

  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${bad_prefix}" "${DEV_ENV}" --
  assert_eq "${LAST_RC}" "1" "invalid OpenSSL prefix empty double-dash exit status"
  assert_eq "${LAST_ERR}" "${expected_err}" "invalid OpenSSL prefix empty double-dash stderr"
}

assert_missing_go_tool_refusal() {
  local tool="$1" pinned bin_dir sentinel
  pinned="$(hardcoded_tool_path "${tool}" || true)"
  if [[ -n "${pinned}" ]]; then
    echo "NOTE: absent-${tool} check skipped on host with ${pinned}; required on Linux guest"
    return 0
  fi

  bin_dir="${TMP_ROOT}/no-${tool}-bin"
  sentinel="${TMP_ROOT}/no-${tool}-ran.log"
  make_isolated_bin_dir "${bin_dir}" "${tool}"

  run_isolated_dev_env "${bin_dir}" "${tool}" "${DEV_ENV}" --go --
  assert_eq "${LAST_RC}" "2" "empty --go -- precedes missing ${tool} exit status"
  assert_eq "${LAST_ERR}" "ERROR: dev-env.sh: missing command after --" "empty --go -- precedes missing ${tool} stderr"

  run_isolated_dev_env "${bin_dir}" "${tool}" "${DEV_ENV}" --go -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "absent ${tool} refusal exit status"
  assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: ${tool}" "absent ${tool} refusal stderr"
  assert_file_absent "${sentinel}" "absent ${tool} child dispatch"
}

test_go_profile_required_tools_refusal() {
  local tool
  for tool in git python3 node npm go openssl pkg-config; do
    assert_missing_go_tool_refusal "${tool}"
  done
}

test_dual_missing_rustc_refusal() {
  local pinned cargo_only_bin sentinel
  pinned="$(hardcoded_tool_path rustc || true)"
  if [[ -n "${pinned}" ]]; then
    echo "NOTE: absent-rustc check skipped on host with ${pinned}; required on Linux guest"
    return 0
  fi

  cargo_only_bin="${TMP_ROOT}/cargo-only-bin"
  sentinel="${TMP_ROOT}/missing-rustc-ran.log"
  make_isolated_bin_dir "${cargo_only_bin}" ""
  cat >"${cargo_only_bin}/cargo" <<'EOF'
#!/usr/bin/env bash
exit 99
EOF
  chmod +x "${cargo_only_bin}/cargo"

  run_with_env "${COLD_HOME}" "${cargo_only_bin}" "${HOST_OPENSSL_PREFIX}" \
    "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "dual route missing-rustc exit status"
  assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: rustc" "dual route missing-rustc stderr"
  assert_file_absent "${sentinel}" "dual route missing-rustc child dispatch"
}

assert_missing_pair_order() {
  local mode="$1" first="$2" second="$3" tool pinned bin_dir sentinel
  local -a prefix_args=(--)
  [[ "${mode}" != "go" ]] || prefix_args=(--go --)
  for tool in "${first}" "${second}"; do
    pinned="$(hardcoded_tool_path "${tool}" || true)"
    if [[ -n "${pinned}" ]]; then
      echo "NOTE: order-${mode}-${first}-${second} check skipped on host with ${pinned}; required on Linux guest"
      return 0
    fi
  done
  bin_dir="${TMP_ROOT}/order-${mode}-${first}-${second}-bin"
  sentinel="${TMP_ROOT}/order-${mode}-${first}-${second}-ran.log"
  make_isolated_bin_dir "${bin_dir}" "${first} ${second}"
  if [[ "${mode}" == "dual" && "${first}" == "rustc" ]]; then
    printf '#!/usr/bin/env bash\nexit 99\n' >"${bin_dir}/cargo"
    chmod +x "${bin_dir}/cargo"
  fi
  run_isolated_dev_env "${bin_dir}" "${first} ${second}" "${DEV_ENV}" "${prefix_args[@]}" "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "order ${mode} ${first} before ${second} exit status"
  assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: ${first}" "order ${mode} ${first} before ${second} stderr"
  assert_file_absent "${sentinel}" "order ${mode} ${first} before ${second} child dispatch"
}

test_check_required_ordering() {
  local pair
  for pair in git:python3 python3:node node:npm npm:go go:openssl openssl:pkg-config; do
    assert_missing_pair_order go "${pair%:*}" "${pair#*:}"
  done
  for pair in go:cargo cargo:rustc rustc:openssl; do
    assert_missing_pair_order dual "${pair%:*}" "${pair#*:}"
  done
}

test_check_required_precedes_fips_only_guard() {
  local empty_modules="${TMP_ROOT}/order-empty-ossl-modules"
  local empty_conf="${TMP_ROOT}/order-empty-openssl.cnf"
  local sentinel="${TMP_ROOT}/order-tool-before-fips.log"
  mkdir -p "${empty_modules}"
  : >"${empty_conf}"

  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" \
    "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "missing cargo before FIPS guard exit status"
  assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "missing cargo before FIPS guard stderr"
  assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "missing cargo before FIPS guard stdout"
  assert_file_absent "${sentinel}" "missing cargo before FIPS guard child dispatch"

  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" \
    "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" --go --
  assert_eq "${LAST_RC}" "2" "empty --go -- before FIPS guard exit status"
  assert_eq "${LAST_ERR}" "ERROR: dev-env.sh: missing command after --" "empty --go -- before FIPS guard stderr"
  assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "empty --go -- before FIPS guard stdout"

  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" \
    "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}"
  assert_eq "${LAST_RC}" "1" "summary missing cargo before FIPS guard exit status"
  assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "summary missing cargo before FIPS guard stderr"
  assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "summary missing cargo before FIPS guard stdout"

  local tool="" candidate bin_dir
  for candidate in go pkg-config npm node python3 git openssl; do
    if ! hardcoded_tool_path "${candidate}" >/dev/null; then
      tool="${candidate}"
      break
    fi
  done
  if [[ -z "${tool}" ]]; then
    echo "NOTE: go-profile missing-tool before FIPS guard check skipped on host (listed Go tools pinned); required on Linux guest"
    return 0
  fi
  bin_dir="${TMP_ROOT}/order-go-${tool}-before-fips-bin"
  make_isolated_bin_dir "${bin_dir}" "${tool}"
  run_isolated_dev_env "${bin_dir}" "${tool}" "RUBIN_OPENSSL_FIPS_MODE=only" \
    "RUBIN_OPENSSL_MODULES=${empty_modules}" "RUBIN_OPENSSL_CONF=${empty_conf}" \
    "${DEV_ENV}" --go -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "go missing ${tool} before FIPS guard exit status"
  assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: ${tool}" "go missing ${tool} before FIPS guard stderr"
  assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "go missing ${tool} before FIPS guard stdout"
  assert_file_absent "${sentinel}" "go missing ${tool} before FIPS guard child dispatch"
}

test_fips_only_guard_blocks_then_dispatches_and_bypasses_self() {
  local empty_modules="${TMP_ROOT}/empty-ossl-modules" empty_conf="${TMP_ROOT}/empty-openssl.cnf"
  local fail_log="${TMP_ROOT}/fips-fail.log" ok_log="${TMP_ROOT}/fips-ok.log" saved_pwd="${PWD}"
  mkdir -p "${empty_modules}"
  : >"${empty_conf}"

  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" \
    "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" --go -- "${RECORDER}" "${fail_log}"
  assert_file_absent "${fail_log}" "failed FIPS preflight child dispatch"
  assert_ne "${LAST_RC}" "0" "failed FIPS preflight exit status"
  assert_contains "${LAST_ERR}" "OpenSSL cannot load provider=fips" "failed FIPS preflight stderr"

  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "${DEV_ENV}" --go -- "${RECORDER}" "${ok_log}"
  assert_eq "${LAST_RC}" "0" "restored FIPS preflight exit status"
  assert_line_count "${ok_log}" "1" "restored FIPS preflight child dispatch count"
  assert_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "restored FIPS guard banner"

  cd "${REPO_ROOT}" || fail "cannot enter repository root"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "${DEV_ENV}" --go -- scripts/crypto/openssl/fips-preflight.sh
  cd "${saved_pwd}" || fail "cannot restore working directory"
  assert_eq "${LAST_RC}" "0" "direct FIPS preflight exit status"
  assert_contains "${LAST_OUT}" "OK: fips-preflight passed for mode=only" "direct FIPS preflight output"
  assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "direct FIPS preflight recursion bypass"

  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "${DEV_ENV}" --go -- "${REPO_ROOT}/scripts/crypto/openssl/fips-preflight.sh"
  assert_eq "${LAST_RC}" "0" "absolute FIPS preflight exit status"
  assert_contains "${LAST_OUT}" "OK: fips-preflight passed for mode=only" "absolute FIPS preflight output"
  assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "absolute FIPS preflight recursion bypass"
}

test_cold_host_legacy_refusal() {
  local sentinel="${TMP_ROOT}/cold-host-legacy-ran.log"
  run_with_env "${BASE_HOME}" "${BASE_PATH}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "cold-host legacy dispatch exit status"
  assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "cold-host legacy dispatch stderr"
  assert_file_absent "${sentinel}" "cold-host legacy child dispatch"
}

test_dual_host_legacy_controls() {
  local dual_path="${BASE_PATH}" marker
  local probe='import json, os, sys; print(json.dumps({"go_only": os.environ.get("RUBIN_GO_ONLY"), "profile": os.environ.get("RUBIN_DEV_ENV_PROFILE"), "interop": os.environ.get("RUBIN_P2P_INTEROP"), "argv": [[i, len(a), a] for i, a in enumerate(sys.argv[1:])]}))'
  local env_probe='import json, os; print(json.dumps([os.environ.get("RUBIN_GO_ONLY"), os.environ.get("RUBIN_DEV_ENV_PROFILE")]))'
  if [[ -x "${BASE_HOME%/}/.cargo/bin/cargo" && -x "${BASE_HOME%/}/.cargo/bin/rustc" ]]; then
    dual_path="${COLD_PATH}"
  fi

  run_with_env "${BASE_HOME}" "${dual_path}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}"
  assert_eq "${LAST_RC}" "0" "dual-host default summary exit status"
  assert_contains "${LAST_OUT}" "OK: dev env looks usable" "dual-host default summary status"
  assert_not_contains "${LAST_OUT}" "cargo: missing" "dual-host summary cargo present"
  assert_not_contains "${LAST_OUT}" "rustc: missing" "dual-host summary rustc present"

  run_with_env "${BASE_HOME}" "${dual_path}" "${HOST_OPENSSL_PREFIX}" \
    "RUBIN_GO_ONLY=1" "RUBIN_DEV_ENV_PROFILE=go" "RUBIN_P2P_INTEROP=1" "${DEV_ENV}" -- python3 -c "${probe}" "--go" "--" ""
  assert_eq "${LAST_RC}" "0" "dual-host legacy dispatch exit status"
  assert_eq "${LAST_OUT}" '{"go_only": null, "profile": null, "interop": "1", "argv": [[0, 4, "--go"], [1, 2, "--"], [2, 0, ""]]}' "dual-host legacy env and argv"

  for marker in "invalid" ""; do
    run_with_env "${BASE_HOME}" "${dual_path}" "${HOST_OPENSSL_PREFIX}" \
      "RUBIN_GO_ONLY=${marker}" "RUBIN_DEV_ENV_PROFILE=${marker}" "${DEV_ENV}" -- python3 -c "${env_probe}"
    assert_eq "${LAST_RC}" "0" "dual-host clears ambient marker '${marker}' exit status"
    assert_eq "${LAST_OUT}" '[null, null]' "dual-host clears ambient marker '${marker}' child env"
  done

  if [[ -x "${BASE_HOME%/}/.cargo/bin/cargo" && -x "${BASE_HOME%/}/.cargo/bin/rustc" ]]; then
    run_with_env "${BASE_HOME}" "${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" \
      "${DEV_ENV}" -- python3 -c 'import os; print(os.environ.get("PATH", ""))'
    assert_eq "${LAST_RC}" "0" "dual-host cargo PATH exit status"
    assert_contains ":${LAST_OUT}:" ":${BASE_HOME%/}/.cargo/bin:" "dual-host cargo PATH prepended"
  fi
}

run_precheck_env() {
  local p="$1"; shift; rm -f -- "${PRECHECK_LOG}"
  run_with_env "${PRECHECK_HOME}" "${p}" "${HOST_OPENSSL_PREFIX}" "GOPATH=${PRECHECK_GOPATH}" "PRECHECK_LOG=${PRECHECK_LOG}" "STUB_GOPATH=${PRECHECK_GOPATH}" "$@"
}

test_security_precheck_modes_and_refusals() {
  local stub="${TMP_ROOT}/precheck-stub.sh" go_bin="${TMP_ROOT}/precheck-go-bin" repo_real pwd_real precheck rules no_rules mode bad link nl=$'\n' sa ga exp_semgrep_fail exp_gosec_fail exp_go exp_dual
  PRECHECK_HOME="${TMP_ROOT}/precheck-home"; PRECHECK_GOPATH="${TMP_ROOT}/precheck-gopath"; PRECHECK_LOG="${TMP_ROOT}/precheck-calls.log"
  mkdir -p "${PRECHECK_HOME}/.local/bin" "${PRECHECK_HOME}/.cargo/bin" "${PRECHECK_GOPATH}/bin" "${go_bin}"
  cat >"${stub}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
name="${0##*/}"; cpath="no-cargo-path"
case ":${PATH}:" in *":${HOME%/}/.cargo/bin:"*|*":${HOME%/}/.cargo/bin/:"*) cpath="has-cargo-path" ;; esac
printf '%s|%s|%s' "${name}" "$(pwd -P)" "${cpath}" >> "${PRECHECK_LOG}"
if [[ $# -gt 0 ]]; then printf '|%s' "$@" >> "${PRECHECK_LOG}"; fi
printf '\n' >> "${PRECHECK_LOG}"
case "${name}" in go) printf '%s\n' "${STUB_GOPATH:-}" ;; semgrep) exit "${STUB_SEMGREP_RC:-0}" ;; gosec) exit "${STUB_GOSEC_RC:-0}" ;; govulncheck) exit "${STUB_GOVULN_RC:-0}" ;; esac
EOF
  chmod +x "${stub}"
  for link in "${PRECHECK_HOME}/.local/bin/semgrep" "${PRECHECK_GOPATH}/bin/gosec" "${PRECHECK_GOPATH}/bin/govulncheck" \
    "${PRECHECK_HOME}/.cargo/bin/cargo" "${PRECHECK_HOME}/.cargo/bin/cargo-audit" "${PRECHECK_HOME}/.cargo/bin/rustc" "${go_bin}/go"; do
    ln -sf "${stub}" "${link}"
  done
  repo_real="$(cd "${REPO_ROOT}" && pwd -P)"; pwd_real="$(pwd -P)"
  precheck="${repo_real}/scripts/security/precheck.sh"; rules="${repo_real}/tools/security/semgrep-rules.yml"
  sa="scan|--config|${rules}|--error|--metrics=off|${repo_real}/clients/go"; ga="-severity|high|-confidence|high|-fmt|text|./..."
  exp_semgrep_fail="semgrep|${pwd_real}|no-cargo-path|${sa}"
  exp_gosec_fail="${exp_semgrep_fail}${nl}gosec|${repo_real}/clients/go|no-cargo-path|${ga}"
  exp_go="${exp_gosec_fail}${nl}govulncheck|${repo_real}/clients/go|no-cargo-path|./..."
  exp_dual="semgrep|${pwd_real}|has-cargo-path|${sa}|${repo_real}/clients/rust${nl}gosec|${repo_real}/clients/go|has-cargo-path|${ga}${nl}govulncheck|${repo_real}/clients/go|has-cargo-path|./...${nl}cargo|${repo_real}/clients/rust|has-cargo-path|audit|--deny|warnings"
  for mode in --ci --local; do
    run_precheck_env "${COLD_PATH}" "${DEV_ENV}" --go -- "${precheck}" "${mode}"
    assert_eq "${LAST_RC}" "0" "go-mode precheck ${mode} exit status"
    assert_eq "$(cat "${PRECHECK_LOG}")" "${exp_go}" "go-mode precheck ${mode} log"
    assert_contains "${LAST_OUT}" "security precheck: PASS" "go-mode precheck ${mode} pass banner"
    assert_not_contains "${LAST_OUT}" "cargo audit" "go-mode precheck ${mode} omits cargo audit"
  done
  run_precheck_env "${COLD_PATH}" "${DEV_ENV}" -- "${precheck}" --ci
  assert_eq "${LAST_RC}" "0" "dual-mode precheck exit status"
  assert_eq "$(cat "${PRECHECK_LOG}")" "${exp_dual}" "dual-mode precheck log"
  assert_contains "${LAST_OUT}" "security precheck: PASS" "dual-mode precheck pass banner"
  run_precheck_env "${go_bin}:${COLD_PATH}" "RUBIN_GO_ONLY=" "${precheck}" --ci
  assert_eq "${LAST_RC}" "0" "empty RUBIN_GO_ONLY dual precheck exit status"
  assert_eq "$(cat "${PRECHECK_LOG}")" "go|${pwd_real}|no-cargo-path|env|GOPATH${nl}${exp_dual}" "empty RUBIN_GO_ONLY dual precheck log"
  for bad in invalid 0; do
    for mode in --ci --help --bad-mode; do
      run_precheck_env "${go_bin}:${COLD_PATH}" "RUBIN_GO_ONLY=${bad}" "${precheck}" "${mode}"
      assert_eq "${LAST_RC}" "2" "invalid RUBIN_GO_ONLY=${bad} ${mode} exit status"
      assert_eq "${LAST_OUT}" "" "invalid RUBIN_GO_ONLY=${bad} ${mode} stdout"
      assert_contains "${LAST_ERR}" "RUBIN_GO_ONLY" "invalid RUBIN_GO_ONLY=${bad} ${mode} stderr"
      assert_file_absent "${PRECHECK_LOG}" "invalid RUBIN_GO_ONLY=${bad} ${mode} precedes go env GOPATH"
    done
  done
  run_precheck_env "${COLD_PATH}" "${DEV_ENV}" --go -- "${precheck}" --help
  assert_eq "${LAST_RC}" "0" "precheck --help exit status"
  assert_contains "${LAST_OUT}" "Usage:" "precheck --help usage"
  assert_file_absent "${PRECHECK_LOG}" "precheck --help skips scanners"
  run_precheck_env "${COLD_PATH}" "${DEV_ENV}" --go -- "${precheck}" --bad-mode
  assert_eq "${LAST_RC}" "1" "precheck --bad-mode exit status"
  assert_contains "${LAST_ERR}" "ERROR: unknown mode: --bad-mode" "precheck --bad-mode stderr"
  assert_file_absent "${PRECHECK_LOG}" "precheck --bad-mode skips scanners"
  no_rules="${TMP_ROOT}/no-rules-repo"; mkdir -p "${no_rules}/scripts/security" "${no_rules}/clients/go"; cp "${precheck}" "${no_rules}/scripts/security/precheck.sh"
  run_precheck_env "${COLD_PATH}" "${DEV_ENV}" --go -- "${no_rules}/scripts/security/precheck.sh" --ci
  assert_eq "${LAST_RC}" "1" "missing semgrep rules exit status"
  assert_contains "${LAST_ERR}" "ERROR: semgrep rules file not found:" "missing semgrep rules stderr"
  assert_file_absent "${PRECHECK_LOG}" "missing semgrep rules precedes semgrep"
  run_precheck_env "${COLD_PATH}" "STUB_SEMGREP_RC=7" "STUB_GOSEC_RC=9" "STUB_GOVULN_RC=11" "${DEV_ENV}" --go -- "${precheck}" --ci
  assert_eq "${LAST_RC}" "7" "failing semgrep exit status"
  assert_eq "$(cat "${PRECHECK_LOG}")" "${exp_semgrep_fail}" "failing semgrep stops before gosec"
  assert_not_contains "${LAST_OUT}" "security precheck: PASS" "failing semgrep omits pass"
  run_precheck_env "${COLD_PATH}" "STUB_GOSEC_RC=9" "STUB_GOVULN_RC=11" "${DEV_ENV}" --go -- "${precheck}" --ci
  assert_eq "${LAST_RC}" "9" "failing gosec exit status"
  assert_eq "$(cat "${PRECHECK_LOG}")" "${exp_gosec_fail}" "failing gosec stops before govulncheck"
  assert_not_contains "${LAST_OUT}" "security precheck: PASS" "failing gosec omits pass"
  run_precheck_env "${COLD_PATH}" "STUB_GOVULN_RC=11" "${DEV_ENV}" --go -- "${precheck}" --ci
  assert_eq "${LAST_RC}" "11" "failing govulncheck exit status"
  assert_eq "$(cat "${PRECHECK_LOG}")" "${exp_go}" "failing govulncheck log"
  assert_not_contains "${LAST_OUT}" "security precheck: PASS" "failing govulncheck omits pass"
}

run_dry_run_box() {
  local art_dir="$1" fault="$2"; shift 2; chmod -R u+rwx -- "${art_dir}" 2>/dev/null || true; rm -rf -- "${art_dir}" "${DRY_BUILD_LOG}" "${DRY_RO_FILE}"
  run_cold_env "RUBIN_PROCESS_ARTIFACT_PARENT=${art_dir}" "DRY_BUILD_LOG=${DRY_BUILD_LOG}" "DRY_FAKE_NODE=${DRY_FAKE_NODE}" "DRY_FAKE_FAULT=${fault}" "DRY_RO_FILE=${DRY_RO_FILE}" "$@"
}
test_dry_run_parity_modes_and_faults() {
  local box="${TMP_ROOT}/dry-run-box" dry_script art_dir="${TMP_ROOT}/dry-run-art" bash_bin bad row_count spec fault need ro_dir ro_mode
  DRY_BUILD_LOG="${TMP_ROOT}/dry-run-build.log"; DRY_FAKE_NODE="${TMP_ROOT}/dry-run-fake-node.py"; DRY_RO_FILE="${TMP_ROOT}/dry-run-ro-path.txt"; dry_script="${box}/scripts/test_node_dry_run_parity.sh"; bash_bin="$(type -P bash)"
  mkdir -p "${box}/scripts"; cp "${REPO_ROOT}/scripts/test_node_dry_run_parity.sh" "${REPO_ROOT}/scripts/devnet-process-common.sh" "${box}/scripts/"; chmod +x "${dry_script}"
  cat >"${box}/scripts/dev-env.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mode="dual"; if [[ "${1:-}" == "--go" ]]; then mode="go"; shift; fi
if [[ "${1:-}" != "--" ]]; then exit 2; fi; shift; tool="${1:-}"; printf '%s|%s\n' "${mode}" "${tool}" >>"${DRY_BUILD_LOG}"
case "${tool}" in
  go) out=""; while [[ $# -gt 0 ]]; do if [[ "$1" == "-o" ]]; then out="${2:-}"; fi; shift; done; cp "${DRY_FAKE_NODE}" "${out}" && chmod +x "${out}" ;;
  cargo) out="${DRY_FAKE_NODE}.cargo"; cp "${DRY_FAKE_NODE}" "${out}" && chmod +x "${out}"; printf '{"reason":"compiler-artifact","target":{"name":"rubin-node","kind":["bin"]},"executable":"%s"}\n' "${out}" ;;
  *) exit 2 ;;
esac
EOF
  chmod +x "${box}/scripts/dev-env.sh"
  cat >"${DRY_FAKE_NODE}" <<'PY'
#!/usr/bin/env python3
import base64
import json
import os
import pathlib
import signal
import stat
import sys
import time

P = pathlib.Path


def env_w(path, obj):
    target = P(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")
    target.write_text(json.dumps({"version": 1, "payload_b64": payload, "checksum": "0" * 64}), encoding="utf-8")


def env_r(path):
    env = json.loads(P(path).read_text(encoding="utf-8"))
    return json.loads(base64.b64decode(env["payload_b64"]))


args, impl, fault = sys.argv[1:], ("rust" if "rust" in P(__file__).name else "go"), os.environ.get("DRY_FAKE_FAULT", "")
opts, plist, flags, i = {"--network": "devnet", "--datadir": "", "--bind": "0.0.0.0:19111", "--max-peers": "64", "--mine-blocks": "0"}, [], set(), 0
while i < len(args):
    tok = args[i]
    if tok in ("--dry-run", "--create-store", "--mine-exit"):
        flags.add(tok)
        i += 1
    elif tok == "--peer":
        plist.append(args[i + 1])
        i += 2
    else:
        opts[tok] = args[i + 1]
        i += 2
dd, bn, mblk = opts["--datadir"], P(opts["--datadir"]).name, int(opts["--mine-blocks"])
if "--create-store" in flags:
    can = ["{:064x}".format(k) for k in range(1, mblk + 1)]
    env_w(P(dd, "blockstore", "index.json"), {"canonical": can})
    for h in can:
        for sub, ext in (("headers", "bin"), ("blocks", "bin"), ("undo", "json")):
            entry = P(dd, "blockstore", sub, "{}.{}".format(h, ext))
            entry.parent.mkdir(parents=True, exist_ok=True)
            entry.write_text("x", encoding="utf-8")
    env_w(P(dd, "chainstate.json"), {
        "version": 2, "has_tip": bool(can), "height": max(0, len(can) - 1),
        "tip_hash": can[-1] if can else "0" * 64, "already_generated": str(len(can) * 50),
        "utxos": [{"txid": h, "vout": 0} for h in can],
    })
    if fault == "bad_cs_json" and bn == "healthy":
        P(dd, "chainstate.json").write_text("{bad", encoding="utf-8")
    elif fault == "bad_cs_b64" and bn == "healthy":
        P(dd, "chainstate.json").write_text(json.dumps({"version": 1, "payload_b64": "!!!"}), encoding="utf-8")
    if "--mine-exit" in flags:
        sys.exit(0)
if "--dry-run" not in flags:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("rubin-node skeleton running", flush=True)
    time.sleep(60)
    sys.exit(0)
if fault == "sigterm_ro" and bn == "datadir-mode-0500":
    if stat.S_IMODE(os.stat(dd).st_mode) != 0o500:
        sys.exit(99)
    P(os.environ["DRY_RO_FILE"]).write_text(dd, encoding="utf-8")
    os.kill(os.getppid(), signal.SIGTERM)
    sys.exit(0)
if fault == "mutate_datadir" and bn == "healthy":
    P(dd, "mutated.tmp").write_text("x", encoding="utf-8")
cid = "88f8a9acdeeb902e27aa2fdcb8c46ecf818bf68dec5273ec1bcc5084e2333103"
if opts.get("--genesis-file"):
    raw = json.loads(P(opts["--genesis-file"]).read_text(encoding="utf-8"))["chain_id_hex"].strip()
    cid = (raw[2:] if raw.startswith(("0x", "0X")) else raw).lower()
peers = list(dict.fromkeys(p for tok in [opts.get("--peers", "")] + plist for p in (x.strip() for x in tok.split(",")) if p))
if fault == "sort_peers" and len(peers) > 1:
    peers.sort()
can, csp = env_r(P(dd, "blockstore", "index.json"))["canonical"], P(dd, "chainstate.json")
cs = env_r(csp) if csp.exists() else {"has_tip": False, "height": 0, "utxos": [], "already_generated": "0", "tip_hash": "0" * 64}
bad_tip = (fault == "bad_tip_absent" and bn == "absent-chainstate") or (fault == "bad_tip_stale" and bn == "stale-chainstate")
tip = can[-1] if (can and bad_tip) else cs["tip_hash"]
ht = str(cs["has_tip"]).lower()
print(json.dumps({
    "network": opts["--network"], "data_dir": dd, "bind_addr": opts["--bind"],
    "max_peers": int(opts["--max-peers"]), "rpc_bind_addr": opts.get("--rpc-bind", ""),
    "mine_address": opts.get("--mine-address", ""), "chain_id_hex": cid, "peers": peers,
}))
print("chainstate: has_tip={} height={} utxos={} already_generated={}{}\n{}\nsync: header_request_has_from={} header_request_limit=512 ibd=true\np2p: peer_slots={} connected={}".format(
    ht, cs["height"], len(cs["utxos"]), cs["already_generated"], " tip=" + tip if can else "",
    "blockstore: tip_height={} tip_hash={}".format(len(can) - 1, can[-1]) if can else "blockstore: empty",
    ht, int(opts["--max-peers"]), 1 if (fault == "rust_mismatch" and impl == "rust") else 0))
PY
  for bad in invalid 0; do
    rm -rf -- "${art_dir}" "${DRY_BUILD_LOG}"; run_in_env "PATH=" "RUBIN_GO_ONLY=${bad}" "RUBIN_PROCESS_ARTIFACT_PARENT=${art_dir}" "DRY_BUILD_LOG=${DRY_BUILD_LOG}" "${bash_bin}" "${dry_script}"
    assert_eq "${LAST_RC}" "2" "invalid RUBIN_GO_ONLY=${bad} dry-run exit status"; assert_eq "${LAST_OUT}" "" "invalid RUBIN_GO_ONLY=${bad} dry-run stdout"
    assert_contains "${LAST_ERR}" "RUBIN_GO_ONLY" "invalid RUBIN_GO_ONLY=${bad} dry-run stderr"; assert_file_absent "${art_dir}" "invalid RUBIN_GO_ONLY=${bad} skips artifact init"; assert_file_absent "${DRY_BUILD_LOG}" "invalid RUBIN_GO_ONLY=${bad} skips build"
  done
  run_dry_run_box "${art_dir}" "" "${DEV_ENV}" --go -- "${dry_script}"
  assert_eq "${LAST_RC}" "0" "go-mode dry-run baseline exit status"; assert_eq "$(cat "${DRY_BUILD_LOG}")" "go|go" "go-mode dry-run build log"
  row_count="$(grep -Ec '^(PASS  .+exit=0|SKIP  )' <<<"${LAST_OUT}")"; assert_eq "${row_count}" "25" "go-mode dry-run row count"
  assert_contains "${LAST_OUT}" "PASS: Go --dry-run profile" "go-mode dry-run pass banner"; assert_not_contains "${LAST_OUT}" "Go/Rust --dry-run parity" "go-mode dry-run omits dual banner"
  for spec in "bad_tip_absent|absent-chainstate: go projection differs" "bad_tip_stale|stale-chainstate: go projection differs" "sort_peers|f3-peers-csv-first: go projection differs" "mutate_datadir|healthy-run-1: go --dry-run mutated" "bad_cs_json|expectation error: failed to read store envelope" "bad_cs_b64|expectation error: invalid store payload"; do
    fault="${spec%%|*}"; need="${spec#*|}"; run_dry_run_box "${art_dir}" "${fault}" "${DEV_ENV}" --go -- "${dry_script}"
    assert_eq "${LAST_RC}" "1" "fault ${fault} exit status"; assert_contains "${LAST_ERR}" "${need}" "fault ${fault} stderr"; assert_not_contains "${LAST_ERR}" "Traceback" "fault ${fault} omits traceback"; assert_not_contains "${LAST_OUT}" "PASS: Go --dry-run profile" "fault ${fault} omits pass banner"
  done
  run_dry_run_box "${art_dir}" "rust_mismatch" "RUBIN_GO_ONLY=" "${dry_script}"
  assert_eq "${LAST_RC}" "1" "dual rust mismatch exit status"; assert_contains "${LAST_ERR}" "cross-client projection mismatch" "dual rust mismatch stderr"
  assert_eq "$(cat "${DRY_BUILD_LOG}")" $'dual|go\ndual|cargo' "dual rust mismatch build log"; assert_not_contains "${LAST_OUT}" "PASS: Go/Rust --dry-run parity" "dual rust mismatch omits pass banner"
  if [[ "$(id -u)" != "0" ]]; then
    run_dry_run_box "${art_dir}" "sigterm_ro" "${DEV_ENV}" --go -- "${dry_script}"
    assert_eq "${LAST_RC}" "143" "sigterm mode-0500 exit status"; [[ -s "${DRY_RO_FILE}" ]] || fail "sigterm mode-0500 missing recorded path"
    ro_dir="$(cat "${DRY_RO_FILE}")"; ro_mode="$(python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "${ro_dir}")"; assert_eq "${ro_mode}" "0o700" "sigterm mode-0500 restores 0700"
  fi
}

COLD_PATH="$(build_cold_path)"
[[ -n "${COLD_PATH}" ]] || fail "filtered cold PATH is empty"
if (PATH="${COLD_PATH}"; hash -r; command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1); then
  fail "filtered cold PATH unexpectedly contains cargo or rustc"
fi
HOST_OPENSSL_PREFIX="$(resolve_openssl_prefix)"

test_go_profile_cold_home_and_exit_code
test_go_profile_omits_cargo_bin_from_path
test_go_profile_unsets_p2p_interop
test_go_profile_forwards_argv_exact
test_dual_route_and_ambient_marker_refuse_missing_cargo
test_malformed_go_forms_refuse_with_usage
test_invalid_openssl_prefix_precedes_usage_and_dispatch
test_go_profile_required_tools_refusal
test_dual_missing_rustc_refusal
test_check_required_ordering
test_check_required_precedes_fips_only_guard
test_fips_only_guard_blocks_then_dispatches_and_bypasses_self
if host_has_rust; then
  test_dual_host_legacy_controls
else
  test_cold_host_legacy_refusal
fi
test_security_precheck_modes_and_refusals
test_dry_run_parity_modes_and_faults

echo "OK: go_ci_env_test passed"
