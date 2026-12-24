#!/usr/bin/env bash
set -euo pipefail
[[ "$(id -u)" != "0" ]] || { echo "FAIL: go_ci_env_test.sh requires a non-root user (rerun with uid != 0)" >&2; exit 1; }

# Behavioral tests for scripts/dev-env.sh Go-only profile selection and dispatch.
# With --fips-mode run only test_fips_mode_spellings and test_fips_only_guard_blocks_then_dispatches_and_bypasses_self.
# With --launcher-fips run only test_launcher_fips_modes.
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != "--fips-mode" && "$1" != "--launcher-fips" ) ]]; then echo "usage: go_ci_env_test.sh [--fips-mode | --launcher-fips]" >&2; exit 2; fi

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
        rm -rf -- "${TMP_ROOT}" 2>/dev/null || { chmod -R u+rwx -- "${TMP_ROOT}" 2>/dev/null || true; rm -rf -- "${TMP_ROOT}" || cleanup_status=$?; } ;;
      *) cleanup_status=1 ;;
    esac
  fi
  (( status == 0 )) || exit "${status}"
  exit "${cleanup_status}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "${COLD_HOME}" "${GOCACHE_DIR}"
printf '#!/usr/bin/env bash\nprintf '\''ran\\n'\'' >> "$1"\n' >"${RECORDER}"
chmod +x "${RECORDER}"
LAST_RC=0; LAST_OUT=""; LAST_ERR=""
# The 25 code points of Unicode White_Space in UTF-8.
UNICODE_SPACE=$'\t\n\v\f\r \xC2\x85\xC2\xA0\xE1\x9A\x80\xE2\x80\x80\xE2\x80\x81\xE2\x80\x82\xE2\x80\x83\xE2\x80\x84\xE2\x80\x85\xE2\x80\x86\xE2\x80\x87\xE2\x80\x88\xE2\x80\x89\xE2\x80\x8A\xE2\x80\xA8\xE2\x80\xA9\xE2\x80\xAF\xE2\x81\x9F\xE3\x80\x80'
fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [[ "$1" == "$2" ]] || fail "$3: expected '$2', got '$1'"; }
assert_ne() { [[ "$1" != "$2" ]] || fail "$3: unexpected '$2'"; }
assert_contains() { [[ "$1" == *"$2"* ]] || fail "$3: missing '$2' in '$1'"; }
assert_not_contains() { [[ "$1" != *"$2"* ]] || fail "$3: unexpected '$2' in '$1'"; }
assert_file_absent() { [[ ! -e "$1" ]] || fail "$2: unexpected file '$1'"; }
assert_line_count() { local actual; [[ -f "$1" ]] || fail "$3: missing file '$1'"; actual="$(wc -l < "$1" | tr -d ' ')"; assert_eq "${actual}" "$2" "$3"; }

build_cold_path() {
  local -a entries=()
  local entry kept=""
  IFS=':' read -r -a entries <<< "${BASE_PATH}"
  if [[ ${#entries[@]} -gt 0 ]]; then
    for entry in "${entries[@]}"; do
      [[ -n "${entry}" ]] || continue
      if [[ "${entry%/}" == "${BASE_HOME%/}/.cargo/bin" || -x "${entry}/cargo" || -x "${entry}/rustc" ]]; then continue; fi
      kept="${kept:+${kept}:}${entry}"
    done
  fi
  printf '%s' "${kept}"
}

resolve_openssl_prefix() {
  local version candidate
  if [[ -n "${RUBIN_OPENSSL_PREFIX:-}" && -x "${RUBIN_OPENSSL_PREFIX}/bin/openssl" ]]; then printf '%s' "${RUBIN_OPENSSL_PREFIX}"; return 0; fi
  if [[ -n "${OPENSSL_DIR:-}" && -x "${OPENSSL_DIR}/bin/openssl" && -f "${OPENSSL_DIR}/ssl/openssl-fips.cnf" ]]; then printf '%s' "${OPENSSL_DIR}"; return 0; fi
  if [[ -r "${REPO_ROOT}/scripts/crypto/openssl/VERSION" ]]; then
    IFS= read -r version < "${REPO_ROOT}/scripts/crypto/openssl/VERSION" || true
    candidate="${BASE_HOME%/}/.cache/rubin-openssl/bundle-${version}"
    if [[ -x "${candidate}/bin/openssl" ]]; then printf '%s' "${candidate}"; return 0; fi
  fi
  fail "OpenSSL FIPS bundle prefix is unavailable"
}

host_has_rust() {
  local check_path="${BASE_PATH}"
  [[ ! -d "${BASE_HOME%/}/.cargo/bin" ]] || check_path="${BASE_HOME%/}/.cargo/bin:${check_path}"
  (PATH="${check_path}"; hash -r; command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1)
}

run_in_env() {
  local out_file="${TMP_ROOT}/last.out" err_file="${TMP_ROOT}/last.err"
  LAST_RC=0; env -i "$@" >"${out_file}" 2>"${err_file}" || LAST_RC=$?
  LAST_OUT="$(cat "${out_file}")"; LAST_ERR="$(cat "${err_file}")"
}
run_with_env() { local home_dir="$1" path_val="$2" openssl_prefix="$3"; shift 3; run_in_env "HOME=${home_dir}" "PATH=${path_val}" "GOCACHE=${GOCACHE_DIR}" "TMPDIR=${TMP_ROOT}" "RUBIN_OPENSSL_PREFIX=${openssl_prefix}" "$@"; }
run_cold_env() { run_with_env "${COLD_HOME}" "${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" "$@"; }

assert_usage_refusal() {
  local label="$1" sentinel="$2"; shift 2
  run_cold_env "$@"
  assert_eq "${LAST_RC}" "2" "${label} exit status"; assert_eq "${LAST_ERR}" "ERROR: dev-env.sh: missing command after --" "${label} stderr"; assert_file_absent "${sentinel}" "${label} child dispatch"
}

hardcoded_tool_path() {
  local tool="$1" dir
  local -a dirs=(/opt/homebrew/bin /usr/local/bin)
  [[ "${tool}" == "openssl" || -z "${HOST_OPENSSL_PREFIX:-}" ]] || dirs+=("${HOST_OPENSSL_PREFIX%/}/bin")
  for dir in "${dirs[@]}"; do
    if [[ -f "${dir}/${tool}" && -x "${dir}/${tool}" ]]; then printf '%s' "${dir}/${tool}"; return 0; fi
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
  case "${dir}" in "${TMP_ROOT}"/*) ;; *) fail "isolated bin dir must stay under TMP_ROOT: ${dir}" ;; esac
  rm -rf -- "${dir}"; mkdir -p "${dir}"
  for tool in bash dirname id mkdir; do
    case " ${omit_tools} " in *" ${tool} "*) continue ;; esac
    resolved="$(resolve_tool_path "${tool}" "${COLD_PATH}:/usr/bin:/bin")"; ln -s "${resolved}" "${dir}/${tool}"
  done
  for tool in git python3 node npm go openssl pkg-config; do
    case " ${omit_tools} " in *" ${tool} "*) continue ;; esac
    [[ ! -e "${dir}/${tool}" ]] || continue
    resolved="$(resolve_tool_path "${tool}" "${HOST_OPENSSL_PREFIX}/bin:${COLD_PATH}:/usr/bin:/bin")"; ln -s "${resolved}" "${dir}/${tool}"
  done
}

run_isolated_dev_env() {
  local bin_dir="$1" omit_tools="$2"; shift 2
  case " ${omit_tools} " in
    *" openssl "*) assert_file_absent "${TMP_ROOT}/absent-openssl-dir" "absent OpenSSL directory"; run_with_env "${COLD_HOME}" "${bin_dir}" "" "OPENSSL_DIR=${TMP_ROOT}/absent-openssl-dir" "$@" ;;
    *) run_with_env "${COLD_HOME}" "${bin_dir}" "${HOST_OPENSSL_PREFIX}" "$@" ;;
  esac
}
test_go_profile_cold_home_and_exit_code() {
  run_cold_env "${DEV_ENV}" --go -- python3 -c 'import os; print(os.environ.get("RUBIN_GO_ONLY", "__UNSET__"))'
  assert_eq "${LAST_RC}" "0" "go profile cold-home exit status"; assert_eq "${LAST_OUT}" "1" "go profile exported child marker"
  run_cold_env "${DEV_ENV}" --go -- bash -c 'exit 37'
  assert_eq "${LAST_RC}" "37" "go profile nonzero child exit status"
  run_cold_env "${DEV_ENV}" --go -- python3 -c 'import os; print(os.getppid())'
  assert_eq "${LAST_RC}" "0" "go profile exec replacement exit status"; assert_eq "${LAST_OUT}" "$$" "go profile exec replacement parent pid"
}
test_go_profile_omits_cargo_bin_from_path() {
  local cargo_home cargo_bin
  if [[ -d "${BASE_HOME%/}/.cargo/bin" ]]; then cargo_home="${BASE_HOME%/}"; else cargo_home="${TMP_ROOT}/probe-home"; mkdir -p "${cargo_home}/.cargo/bin"; fi
  cargo_bin="${cargo_home}/.cargo/bin"
  assert_not_contains ":${COLD_PATH}:" ":${cargo_bin}:" "initial cold PATH omits cargo bin"
  run_with_env "${cargo_home}" "${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}" --go -- python3 -c 'import os; print(os.environ.get("PATH", ""))'
  assert_eq "${LAST_RC}" "0" "go profile warm-home exit status"; assert_not_contains ":${LAST_OUT}:" ":${cargo_bin}:" "go profile child PATH omits cargo bin"
}
test_go_profile_unsets_p2p_interop() {
  local probe='import json, os; print(json.dumps([os.environ.get("RUBIN_GO_ONLY"), os.environ.get("RUBIN_P2P_INTEROP")]))'
  run_cold_env "RUBIN_P2P_INTEROP=1" "${DEV_ENV}" --go -- python3 -c "${probe}"
  assert_eq "${LAST_RC}" "0" "go profile interop=1 exit status"; assert_eq "${LAST_OUT}" '["1", null]' "go profile unsets RUBIN_P2P_INTEROP=1"
  run_cold_env "RUBIN_P2P_INTEROP=" "${DEV_ENV}" --go -- python3 -c "${probe}"
  assert_eq "${LAST_RC}" "0" "go profile empty interop exit status"; assert_eq "${LAST_OUT}" '["1", null]' "go profile unsets empty RUBIN_P2P_INTEROP"
}
test_go_profile_forwards_argv_exact() {
  local bad_cmd probe='import json, sys; print(json.dumps([[i, len(a), a] for i, a in enumerate(sys.argv[1:])]))'
  run_cold_env "${DEV_ENV}" --go -- python3 -c "${probe}" "two words" "--" ""
  assert_eq "${LAST_RC}" "0" "go profile argv forwarding exit status"; assert_eq "${LAST_OUT}" '[[0, 9, "two words"], [1, 2, "--"], [2, 0, ""]]' "go profile argv forwarding elements"
  run_cold_env "${DEV_ENV}" --go -- python3 -c "${probe}" "--go" "--" ""
  assert_eq "${LAST_RC}" "0" "go profile trailing --go exit status"; assert_eq "${LAST_OUT}" '[[0, 4, "--go"], [1, 2, "--"], [2, 0, ""]]' "go profile trailing --go elements"
  for bad_cmd in "--" "-c"; do run_cold_env "${DEV_ENV}" --go -- "${bad_cmd}"; assert_ne "${LAST_RC}" "0" "--go -- ${bad_cmd} fails exec"; assert_not_contains "${LAST_OUT}" "OK: dev env looks usable" "--go -- ${bad_cmd} omits summary"; done
  run_cold_env "${DEV_ENV}" -- python3 -c "${probe}" "--go"
  assert_eq "${LAST_RC}" "1" "dual dispatch with trailing --go refuses missing cargo"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "dual dispatch with trailing --go stderr"
}
test_dual_route_and_ambient_marker_refuse_missing_cargo() {
  local sentinel="${TMP_ROOT}/dual-cold-ran.log"
  run_cold_env "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "dual route missing-cargo exit status"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "dual route missing-cargo stderr"; assert_file_absent "${sentinel}" "dual route missing-cargo child dispatch"
  run_cold_env "RUBIN_GO_ONLY=1" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "ambient RUBIN_GO_ONLY on dual route exit status"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient RUBIN_GO_ONLY on dual route stderr"; assert_file_absent "${sentinel}" "ambient RUBIN_GO_ONLY dual child dispatch"
  run_cold_env "RUBIN_GO_ONLY=1" "${DEV_ENV}"
  assert_eq "${LAST_RC}" "1" "ambient RUBIN_GO_ONLY on summary exit status"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient RUBIN_GO_ONLY on summary stderr"
  run_cold_env "RUBIN_DEV_ENV_PROFILE=go" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "ambient RUBIN_DEV_ENV_PROFILE on dual route exit status"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient RUBIN_DEV_ENV_PROFILE on dual route stderr"; assert_file_absent "${sentinel}" "ambient RUBIN_DEV_ENV_PROFILE dual child dispatch"
  run_cold_env "RUBIN_GO_ONLY=invalid" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "ambient invalid RUBIN_GO_ONLY on dual route exit status"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "ambient invalid RUBIN_GO_ONLY on dual route stderr"; assert_file_absent "${sentinel}" "ambient invalid RUBIN_GO_ONLY dual child dispatch"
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
  local bad_prefix="${TMP_ROOT}/missing-openssl-prefix" sentinel="${TMP_ROOT}/bad-prefix-ran.log" expected_err="ERROR: RUBIN_OPENSSL_PREFIX is set but missing bin/openssl: ${TMP_ROOT}/missing-openssl-prefix"
  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${bad_prefix}" "${DEV_ENV}" --go -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "invalid OpenSSL prefix dispatch exit status"; assert_eq "${LAST_ERR}" "${expected_err}" "invalid OpenSSL prefix dispatch stderr"; assert_file_absent "${sentinel}" "invalid OpenSSL prefix child dispatch"
  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${bad_prefix}" "${DEV_ENV}" --go
  assert_eq "${LAST_RC}" "1" "invalid OpenSSL prefix malformed-go exit status"; assert_eq "${LAST_ERR}" "${expected_err}" "invalid OpenSSL prefix malformed-go stderr"
  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${bad_prefix}" "${DEV_ENV}" --
  assert_eq "${LAST_RC}" "1" "invalid OpenSSL prefix empty double-dash exit status"; assert_eq "${LAST_ERR}" "${expected_err}" "invalid OpenSSL prefix empty double-dash stderr"
}
assert_missing_go_tool_refusal() {
  local tool="$1" pinned bin_dir sentinel
  pinned="$(hardcoded_tool_path "${tool}" || true)"
  if [[ -n "${pinned}" ]]; then echo "NOTE: absent-${tool} check skipped on host with ${pinned}; required on Linux guest"; return 0; fi
  bin_dir="${TMP_ROOT}/no-${tool}-bin"; sentinel="${TMP_ROOT}/no-${tool}-ran.log"
  make_isolated_bin_dir "${bin_dir}" "${tool}"
  run_isolated_dev_env "${bin_dir}" "${tool}" "${DEV_ENV}" --go --
  assert_eq "${LAST_RC}" "2" "empty --go -- precedes missing ${tool} exit status"; assert_eq "${LAST_ERR}" "ERROR: dev-env.sh: missing command after --" "empty --go -- precedes missing ${tool} stderr"
  run_isolated_dev_env "${bin_dir}" "${tool}" "${DEV_ENV}" --go -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "absent ${tool} refusal exit status"; assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: ${tool}" "absent ${tool} refusal stderr"; assert_file_absent "${sentinel}" "absent ${tool} child dispatch"
}
test_go_profile_required_tools_refusal() { local tool; for tool in git python3 node npm go openssl pkg-config; do assert_missing_go_tool_refusal "${tool}"; done; }
test_dual_missing_rustc_refusal() {
  local pinned cargo_only_bin sentinel
  pinned="$(hardcoded_tool_path rustc || true)"
  if [[ -n "${pinned}" ]]; then echo "NOTE: absent-rustc check skipped on host with ${pinned}; required on Linux guest"; return 0; fi
  cargo_only_bin="${TMP_ROOT}/cargo-only-bin"; sentinel="${TMP_ROOT}/missing-rustc-ran.log"
  make_isolated_bin_dir "${cargo_only_bin}" ""
  printf '#!/usr/bin/env bash\nexit 99\n' >"${cargo_only_bin}/cargo"; chmod +x "${cargo_only_bin}/cargo"
  run_with_env "${COLD_HOME}" "${cargo_only_bin}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "dual route missing-rustc exit status"; assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: rustc" "dual route missing-rustc stderr"; assert_file_absent "${sentinel}" "dual route missing-rustc child dispatch"
}
assert_missing_pair_order() {
  local mode="$1" first="$2" second="$3" tool pinned bin_dir sentinel
  local -a prefix_args=(--)
  [[ "${mode}" != "go" ]] || prefix_args=(--go --)
  for tool in "${first}" "${second}"; do
    pinned="$(hardcoded_tool_path "${tool}" || true)"
    if [[ -n "${pinned}" ]]; then echo "NOTE: order-${mode}-${first}-${second} check skipped on host with ${pinned}; required on Linux guest"; return 0; fi
  done
  bin_dir="${TMP_ROOT}/order-${mode}-${first}-${second}-bin"; sentinel="${TMP_ROOT}/order-${mode}-${first}-${second}-ran.log"
  make_isolated_bin_dir "${bin_dir}" "${first} ${second}"
  if [[ "${mode}" == "dual" && "${first}" == "rustc" ]]; then printf '#!/usr/bin/env bash\nexit 99\n' >"${bin_dir}/cargo"; chmod +x "${bin_dir}/cargo"; fi
  run_isolated_dev_env "${bin_dir}" "${first} ${second}" "${DEV_ENV}" "${prefix_args[@]}" "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "order ${mode} ${first} before ${second} exit status"; assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: ${first}" "order ${mode} ${first} before ${second} stderr"; assert_file_absent "${sentinel}" "order ${mode} ${first} before ${second} child dispatch"
}
test_check_required_ordering() {
  local pair
  for pair in git:python3 python3:node node:npm npm:go go:openssl openssl:pkg-config; do assert_missing_pair_order go "${pair%:*}" "${pair#*:}"; done
  for pair in go:cargo cargo:rustc rustc:openssl; do assert_missing_pair_order dual "${pair%:*}" "${pair#*:}"; done
}
test_check_required_precedes_fips_only_guard() {
  local empty_modules="${TMP_ROOT}/order-empty-ossl-modules" empty_conf="${TMP_ROOT}/order-empty-openssl.cnf" sentinel="${TMP_ROOT}/order-tool-before-fips.log" tool="" candidate bin_dir
  mkdir -p "${empty_modules}"; : >"${empty_conf}"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "missing cargo before FIPS guard exit status"; assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "missing cargo before FIPS guard stderr"; assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "missing cargo before FIPS guard stdout"; assert_file_absent "${sentinel}" "missing cargo before FIPS guard child dispatch"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" --go --
  assert_eq "${LAST_RC}" "2" "empty --go -- before FIPS guard exit status"; assert_eq "${LAST_ERR}" "ERROR: dev-env.sh: missing command after --" "empty --go -- before FIPS guard stderr"; assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "empty --go -- before FIPS guard stdout"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}"
  assert_eq "${LAST_RC}" "1" "summary missing cargo before FIPS guard exit status"; assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: cargo" "summary missing cargo before FIPS guard stderr"; assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "summary missing cargo before FIPS guard stdout"
  for candidate in go pkg-config npm node python3 git openssl; do
    if ! hardcoded_tool_path "${candidate}" >/dev/null; then tool="${candidate}"; break; fi
  done
  if [[ -z "${tool}" ]]; then echo "NOTE: go-profile missing-tool before FIPS guard check skipped on host (listed Go tools pinned); required on Linux guest"; return 0; fi
  bin_dir="${TMP_ROOT}/order-go-${tool}-before-fips-bin"; make_isolated_bin_dir "${bin_dir}" "${tool}"
  run_isolated_dev_env "${bin_dir}" "${tool}" "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" --go -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "go missing ${tool} before FIPS guard exit status"; assert_eq "${LAST_ERR}" "ERROR: missing required tool in PATH: ${tool}" "go missing ${tool} before FIPS guard stderr"; assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "go missing ${tool} before FIPS guard stdout"; assert_file_absent "${sentinel}" "go missing ${tool} before FIPS guard child dispatch"
}

test_fips_only_guard_blocks_then_dispatches_and_bypasses_self() {
  local empty_modules="${TMP_ROOT}/empty-ossl-modules" empty_conf="${TMP_ROOT}/empty-openssl.cnf" fail_log="${TMP_ROOT}/fips-fail.log" ok_log="${TMP_ROOT}/fips-ok.log" saved_pwd="${PWD}"
  mkdir -p "${empty_modules}"; : >"${empty_conf}"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "RUBIN_OPENSSL_MODULES=${empty_modules}" "RUBIN_OPENSSL_CONF=${empty_conf}" "${DEV_ENV}" --go -- "${RECORDER}" "${fail_log}"
  assert_file_absent "${fail_log}" "failed FIPS preflight child dispatch"; assert_ne "${LAST_RC}" "0" "failed FIPS preflight exit status"; assert_contains "${LAST_ERR}" "OpenSSL cannot load provider=fips" "failed FIPS preflight stderr"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "${DEV_ENV}" --go -- "${RECORDER}" "${ok_log}"
  assert_eq "${LAST_RC}" "0" "restored FIPS preflight exit status"; assert_line_count "${ok_log}" "1" "restored FIPS preflight child dispatch count"; assert_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "restored FIPS guard banner"
  cd "${REPO_ROOT}" || fail "cannot enter repository root"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "${DEV_ENV}" --go -- scripts/crypto/openssl/fips-preflight.sh
  cd "${saved_pwd}" || fail "cannot restore working directory"
  assert_eq "${LAST_RC}" "0" "direct FIPS preflight exit status"; assert_contains "${LAST_OUT}" "OK: fips-preflight passed for mode=only" "direct FIPS preflight output"; assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "direct FIPS preflight recursion bypass"
  run_cold_env "RUBIN_OPENSSL_FIPS_MODE=only" "${DEV_ENV}" --go -- "${REPO_ROOT}/scripts/crypto/openssl/fips-preflight.sh"
  assert_eq "${LAST_RC}" "0" "absolute FIPS preflight exit status"; assert_contains "${LAST_OUT}" "OK: fips-preflight passed for mode=only" "absolute FIPS preflight output"; assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "absolute FIPS preflight recursion bypass"
}

# Run one assertion and count a failure instead of stopping, so that later inputs still report.
check() { ( "$@" ) || FIPS_MISMATCHES=$((FIPS_MISMATCHES + 1)); }
count_text() { printf '%s\n' "$1" | grep -cF -- "$2" || true; }
count_probes() { grep -cxF -- "$1" "${FIPS_PROBE_LOG}" || true; }
run_fips_preflight() {
  local prefix="$1"; shift
  : >"${FIPS_PROBE_LOG}"
  run_with_env "${COLD_HOME}" "${prefix}/bin:${COLD_PATH}" "${prefix}" "LD_LIBRARY_PATH=${prefix}/lib64:${prefix}/lib" "$@" "${FIPS_PREFLIGHT}"
}
run_fips_wrapper() {
  local prefix="$1"; shift
  : >"${FIPS_PROBE_LOG}"; rm -f -- "${FIPS_CHILD_LOG}"
  run_with_env "${COLD_HOME}" "${COLD_PATH}" "${prefix}" "$@"
}
make_openssl_recorder_prefix() {
  local entry
  mkdir -p "${FIPS_PROBE_PREFIX}/bin"
  for entry in ssl lib lib64; do
    [[ ! -e "${HOST_OPENSSL_PREFIX}/${entry}" ]] || ln -s "${HOST_OPENSSL_PREFIX}/${entry}" "${FIPS_PROBE_PREFIX}/${entry}"
  done
  printf '#!/usr/bin/env bash\nprintf '\''%%s\\n'\'' "$*" >>%q\nexec %q "$@"\n' "${FIPS_PROBE_LOG}" "${HOST_OPENSSL_PREFIX}/bin/openssl" >"${FIPS_PROBE_PREFIX}/bin/openssl"
  chmod +x "${FIPS_PROBE_PREFIX}/bin/openssl"
}
check_fips_load_refused() {
  local label="$1" mode="RUBIN_OPENSSL_FIPS_MODE=$2" load_error="ERROR: OpenSSL cannot load provider=fips"
  run_fips_preflight "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "${mode}"
  check assert_eq "${LAST_RC}" "1" "${label} standalone exit status"
  check assert_contains "${LAST_ERR}" "${load_error}" "${label} standalone stderr"
  run_fips_wrapper "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "${mode}" "${DEV_ENV}" --go -- "${RECORDER}" "${FIPS_CHILD_LOG}"
  check assert_file_absent "${FIPS_CHILD_LOG}" "${label} guarded child dispatch"
  check assert_eq "${LAST_RC}" "1" "${label} guarded exit status"
  check assert_contains "${LAST_ERR}" "${load_error}" "${label} guarded stderr"
}
check_unguarded_child() {
  local label="$1"; shift
  run_fips_wrapper "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "$@" "${DEV_ENV}" --go -- "${RECORDER}" "${FIPS_CHILD_LOG}"
  check assert_eq "${LAST_RC}" "0" "${label} wrapper exit status"
  check assert_line_count "${FIPS_CHILD_LOG}" "1" "${label} child dispatch count"
  check assert_not_contains "${LAST_OUT}" "enforcing FIPS-only runtime guard" "${label} wrapper stdout"
}
check_mode_off() {
  local label="$1"; shift
  run_fips_preflight "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "$@"
  check assert_eq "${LAST_RC}" "0" "${label} standalone exit status"
  check assert_contains "${LAST_OUT}" $'[fips-preflight] mode=off\n' "${label} standalone mode"
  check assert_not_contains "${LAST_OUT}" "trying to load provider=fips" "${label} standalone stdout"
  check assert_not_contains "${LAST_ERR}" "provider=fips not available" "${label} standalone stderr"
  check_unguarded_child "${label}" "$@"
}
check_mode_ready() {
  local label="$1" mode="RUBIN_OPENSSL_FIPS_MODE=$2"
  run_fips_preflight "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "${mode}"
  check assert_eq "${LAST_RC}" "0" "${label} standalone exit status"
  check assert_contains "${LAST_OUT}" $'[fips-preflight] mode=ready\n' "${label} standalone mode"
  check assert_contains "${LAST_ERR}" "WARN: provider=fips not available" "${label} standalone stderr"
  check_unguarded_child "${label}" "${mode}"
}
check_mode_only_with_bundle() {
  local label="$1" mode="RUBIN_OPENSSL_FIPS_MODE=$2" child="${TMP_ROOT}/fips-child.sh" modules="${HOST_OPENSSL_PREFIX}/lib64/ossl-modules" ok="OK: fips-preflight passed for mode=only"
  [[ ! -d "${HOST_OPENSSL_PREFIX}/lib/ossl-modules" ]] || modules="${HOST_OPENSSL_PREFIX}/lib/ossl-modules"
  printf '#!/usr/bin/env bash\nprintf '\''child conf=%%s modules=%%s\\n'\'' "${OPENSSL_CONF-unset}" "${OPENSSL_MODULES-unset}" | tee -a "$1"\n' >"${child}"; chmod +x "${child}"
  run_fips_wrapper "${HOST_OPENSSL_PREFIX}" "${mode}" "${DEV_ENV}" --go -- "${child}" "${FIPS_CHILD_LOG}"
  check assert_contains "${LAST_OUT}" "[fips-preflight] OPENSSL_CONF=${HOST_OPENSSL_PREFIX}/ssl/openssl-fips.cnf"$'\n' "${label} config at preflight"
  check assert_eq "${LAST_RC}" "0" "${label} guarded exit status"
  check assert_line_count "${FIPS_CHILD_LOG}" "1" "${label} guarded child dispatch count"
  check assert_eq "$(count_text "${LAST_OUT}" "enforcing FIPS-only runtime guard")" "1" "${label} guard count"
  check assert_eq "$(count_text "${LAST_OUT}" "${ok}")" "1" "${label} successful preflight count"
  check assert_contains "${LAST_OUT}" "${ok}"$'\n'"child conf=${HOST_OPENSSL_PREFIX}/ssl/openssl-fips.cnf modules=${modules}" "${label} child paths after the guard"
  run_fips_wrapper "${FIPS_PROBE_PREFIX}" "${mode}" "${DEV_ENV}" --go -- "${RECORDER}" "${FIPS_CHILD_LOG}"
  check assert_eq "${LAST_RC}" "0" "${label} recorded guard exit status"
  check assert_eq "$(count_probes "list -signature-algorithms -provider fips")" "2" "${label} provider ML-DSA listing and requirement"
  check assert_eq "$(count_probes "list -signature-algorithms -propquery fips=yes")" "1" "${label} fips=yes ML-DSA requirement"
}
check_mode_refused() {
  local label="$1"
  check assert_eq "${LAST_RC}" "1" "${label} exit status"
  check assert_eq "${LAST_ERR}" "ERROR: invalid RUBIN_OPENSSL_FIPS_MODE" "${label} stderr"
  check assert_eq "${LAST_OUT}" "" "${label} stdout"
  check assert_eq "$(cat "${FIPS_PROBE_LOG}")" "" "${label} OpenSSL calls"
}
check_invalid_mode() {
  local label="$1" mode="RUBIN_OPENSSL_FIPS_MODE=$2" skip
  for skip in 1 0; do
    run_fips_wrapper "${FIPS_PROBE_PREFIX}" "${FIPS_UNUSABLE[@]}" "${mode}" "RUBIN_OPENSSL_SKIP_FIPS_GUARD=${skip}" "${DEV_ENV}" --go -- "${RECORDER}" "${FIPS_CHILD_LOG}"
    check assert_file_absent "${FIPS_CHILD_LOG}" "${label} skip=${skip} child dispatch"
    check_mode_refused "${label} skip=${skip} wrapper"
    run_fips_wrapper "${FIPS_PROBE_PREFIX}" "${FIPS_UNUSABLE[@]}" "${mode}" "RUBIN_OPENSSL_SKIP_FIPS_GUARD=${skip}" "${DEV_ENV}"
    check_mode_refused "${label} skip=${skip} summary"
  done
  run_fips_preflight "${FIPS_PROBE_PREFIX}" "${FIPS_UNUSABLE[@]}" "${mode}"
  check_mode_refused "${label} standalone"
}

test_fips_mode_spellings() {
  local FIPS_MISMATCHES=0 FIPS_PREFLIGHT="${REPO_ROOT}/scripts/crypto/openssl/fips-preflight.sh"
  local FIPS_PROBE_PREFIX="${TMP_ROOT}/openssl-recorder" FIPS_PROBE_LOG="${TMP_ROOT}/openssl-calls.log" FIPS_CHILD_LOG="${TMP_ROOT}/fips-mode-child.log"
  local -a FIPS_UNUSABLE=("RUBIN_OPENSSL_CONF=/dev/null" "RUBIN_OPENSSL_MODULES=/dev/null")
  make_openssl_recorder_prefix

  check_fips_load_refused "ONLY" "ONLY"
  check_fips_load_refused "only" "only"
  check_fips_load_refused "U+0020 padded OnLy" " OnLy "
  check_fips_load_refused "U+00A0 padded OnLy" $'\xC2\xA0OnLy\xC2\xA0'

  check_mode_only_with_bundle "only with bundle" "only"
  check_mode_only_with_bundle "U+0020 padded OnLy with bundle" " OnLy "

  check_mode_off "unset mode"
  check_mode_off "empty mode" "RUBIN_OPENSSL_FIPS_MODE="
  check_mode_off "whitespace mode" "RUBIN_OPENSSL_FIPS_MODE=${UNICODE_SPACE}"
  check_mode_off "off" "RUBIN_OPENSSL_FIPS_MODE=off"
  check_mode_off "U+0020 padded OFF" "RUBIN_OPENSSL_FIPS_MODE= OFF "
  # Both sides hold the 25 code points twice, so one trim pass over the list leaves part of them.
  check_mode_off "doubly padded OFF" "RUBIN_OPENSSL_FIPS_MODE=${UNICODE_SPACE}${UNICODE_SPACE}OFF${UNICODE_SPACE}${UNICODE_SPACE}"

  check_mode_ready "ready" "ready"
  check_mode_ready "U+0020 padded ReAdY" " ReAdY "
  run_fips_wrapper "${HOST_OPENSSL_PREFIX}" "RUBIN_OPENSSL_FIPS_MODE=ready" "RUBIN_DEV_ENV_FIPS_MODE=only" "LC_ALL=POSIX" "${DEV_ENV}" --go -- bash -c 'printf "conf=%s lc_all=%s cached=%s\n" "${OPENSSL_CONF-unset}" "${LC_ALL-unset}" "${RUBIN_DEV_ENV_FIPS_MODE-unset}"'
  check assert_eq "${LAST_RC}" "0" "ready without overrides exit status"
  check assert_eq "${LAST_OUT}" "conf=unset lc_all=POSIX cached=unset" "ready without overrides child environment"

  check_unguarded_child "skipped guard for padded OnLy" "RUBIN_OPENSSL_FIPS_MODE= OnLy " "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1"
  run_fips_wrapper "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "RUBIN_OPENSSL_FIPS_MODE= OnLy " "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1" "${DEV_ENV}" --go -- bash -c 'printf "conf=%s modules=%s\n" "${OPENSSL_CONF-unset}" "${OPENSSL_MODULES-unset}"'
  check assert_eq "${LAST_OUT}" "conf=/dev/null modules=/dev/null" "padded OnLy explicit overrides at the child"
  run_fips_wrapper "${HOST_OPENSSL_PREFIX}" "${FIPS_UNUSABLE[@]}" "RUBIN_OPENSSL_FIPS_MODE= OnLy " "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1" "${DEV_ENV}" --go -- "${FIPS_PREFLIGHT}"
  check assert_eq "${LAST_RC}" "1" "requested preflight with skipped guard exit status"
  check assert_contains "${LAST_ERR}" "ERROR: OpenSSL cannot load provider=fips" "requested preflight with skipped guard stderr"

  # The recorder sees the version probe of mode off in the preflight and the wrapper summary before an empty record counts.
  run_fips_preflight "${FIPS_PROBE_PREFIX}" "${FIPS_UNUSABLE[@]}" "RUBIN_OPENSSL_FIPS_MODE=off"
  check assert_eq "$(count_probes "version -a")" "1" "recorded standalone version probe"
  run_fips_wrapper "${FIPS_PROBE_PREFIX}" "${FIPS_UNUSABLE[@]}" "RUBIN_OPENSSL_FIPS_MODE=off" "${DEV_ENV}"
  check assert_eq "$(count_probes "version")" "1" "recorded summary version probe"
  check_invalid_mode "strict" "strict"
  check_invalid_mode "on ly" "on ly"
  check_invalid_mode "U+200B padded off" $'\xE2\x80\x8Boff\xE2\x80\x8B'
  run_fips_wrapper "${TMP_ROOT}/missing-openssl-prefix" "RUBIN_OPENSSL_FIPS_MODE=strict" "${DEV_ENV}" --go -- "${RECORDER}" "${FIPS_CHILD_LOG}"
  check assert_file_absent "${FIPS_CHILD_LOG}" "strict with unusable prefix child dispatch"
  check_mode_refused "strict with unusable prefix"

  (( FIPS_MISMATCHES == 0 )) || fail "FIPS mode mismatches: ${FIPS_MISMATCHES}"
}

test_cold_host_legacy_refusal() {
  local sentinel="${TMP_ROOT}/cold-host-legacy-ran.log" missing="cargo" check_path="${BASE_PATH}"
  [[ ! -d "${BASE_HOME%/}/.cargo/bin" ]] || check_path="${BASE_HOME%/}/.cargo/bin:${check_path}"; if (PATH="${check_path}"; hash -r; command -v cargo >/dev/null 2>&1); then missing="rustc"; fi
  run_with_env "${BASE_HOME}" "${BASE_PATH}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}" -- "${RECORDER}" "${sentinel}"
  assert_eq "${LAST_RC}" "1" "cold-host legacy dispatch exit status"; assert_contains "${LAST_ERR}" "ERROR: missing required tool in PATH: ${missing}" "cold-host legacy dispatch stderr"; assert_file_absent "${sentinel}" "cold-host legacy child dispatch"
}

test_dual_host_legacy_controls() {
  local dual_path="${BASE_PATH}" marker
  local probe='import json, os, sys; print(json.dumps({"go_only": os.environ.get("RUBIN_GO_ONLY"), "profile": os.environ.get("RUBIN_DEV_ENV_PROFILE"), "interop": os.environ.get("RUBIN_P2P_INTEROP"), "argv": [[i, len(a), a] for i, a in enumerate(sys.argv[1:])]}))'
  local env_probe='import json, os; print(json.dumps([os.environ.get("RUBIN_GO_ONLY"), os.environ.get("RUBIN_DEV_ENV_PROFILE")]))'
  [[ ! -x "${BASE_HOME%/}/.cargo/bin/cargo" || ! -x "${BASE_HOME%/}/.cargo/bin/rustc" ]] || dual_path="${COLD_PATH}"
  run_with_env "${BASE_HOME}" "${dual_path}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}"
  assert_eq "${LAST_RC}" "0" "dual-host default summary exit status"; assert_contains "${LAST_OUT}" "OK: dev env looks usable" "dual-host default summary status"; assert_not_contains "${LAST_OUT}" "cargo: missing" "dual-host summary cargo present"; assert_not_contains "${LAST_OUT}" "rustc: missing" "dual-host summary rustc present"
  run_with_env "${BASE_HOME}" "${dual_path}" "${HOST_OPENSSL_PREFIX}" "RUBIN_GO_ONLY=1" "RUBIN_DEV_ENV_PROFILE=go" "RUBIN_P2P_INTEROP=1" "${DEV_ENV}" -- python3 -c "${probe}" "--go" "--" ""
  assert_eq "${LAST_RC}" "0" "dual-host legacy dispatch exit status"; assert_eq "${LAST_OUT}" '{"go_only": null, "profile": null, "interop": "1", "argv": [[0, 4, "--go"], [1, 2, "--"], [2, 0, ""]]}' "dual-host legacy env and argv"
  for marker in "invalid" ""; do
    run_with_env "${BASE_HOME}" "${dual_path}" "${HOST_OPENSSL_PREFIX}" "RUBIN_GO_ONLY=${marker}" "RUBIN_DEV_ENV_PROFILE=${marker}" "${DEV_ENV}" -- python3 -c "${env_probe}"
    assert_eq "${LAST_RC}" "0" "dual-host clears ambient marker '${marker}' exit status"; assert_eq "${LAST_OUT}" '[null, null]' "dual-host clears ambient marker '${marker}' child env"
  done
  if [[ -x "${BASE_HOME%/}/.cargo/bin/cargo" && -x "${BASE_HOME%/}/.cargo/bin/rustc" ]]; then
    run_with_env "${BASE_HOME}" "${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" "${DEV_ENV}" -- python3 -c 'import os; print(os.environ.get("PATH", ""))'
    assert_eq "${LAST_RC}" "0" "dual-host cargo PATH exit status"; assert_contains ":${LAST_OUT}:" ":${BASE_HOME%/}/.cargo/bin:" "dual-host cargo PATH prepended"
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
case "${name}" in go) printf '%s\n' "${STUB_GOPATH:-}" ;; semgrep) exit "${STUB_SEMGREP_RC:-0}" ;; gosec) exit "${STUB_GOSEC_RC:-0}" ;; govulncheck) exit "${STUB_GOVULN_RC:-0}" ;; cargo) exit "${STUB_CARGO_RC:-0}" ;; esac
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
  run_precheck_env "${COLD_PATH}" "STUB_CARGO_RC=13" "${DEV_ENV}" -- "${precheck}" --ci
  assert_eq "${LAST_RC}" "13" "failing cargo audit exit status"; assert_eq "$(cat "${PRECHECK_LOG}")" "${exp_dual}" "failing cargo audit log"; assert_not_contains "${LAST_OUT}" "security precheck: PASS" "failing cargo audit omits pass"
  run_precheck_env "${go_bin}:${COLD_PATH}" "RUBIN_GO_ONLY=" "HOME=${no_rules}" "${precheck}" --ci
  assert_eq "${LAST_RC}" "1" "dual missing cargo exit status"; assert_contains "${LAST_ERR}" "ERROR: required command not found: cargo" "dual missing cargo stderr"; assert_not_contains "$(cat "${PRECHECK_LOG}")" "semgrep|" "dual missing cargo precedes semgrep"
}

run_dry_run_box() {
  local art_dir="$1" fault="$2"; shift 2; chmod -R u+rwx -- "${art_dir}" 2>/dev/null || true; rm -rf -- "${art_dir}" "${DRY_BUILD_LOG}" "${DRY_RO_FILE}"
  run_cold_env "RUBIN_PROCESS_ARTIFACT_PARENT=${art_dir}" "DRY_BUILD_LOG=${DRY_BUILD_LOG}" "DRY_FAKE_NODE=${DRY_FAKE_NODE}" "DRY_FAKE_FAULT=${fault}" "DRY_RO_FILE=${DRY_RO_FILE}" "$@"
}
test_dry_run_parity_modes_and_faults() {
  local box="${TMP_ROOT}/dry-run-box" dry_script art_dir="${TMP_ROOT}/dry-run-art" bash_bin bad row_count spec fault need ro_dir ro_mode skip_bin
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
if bn == "hardlinked-chainstate":
    csf = P(dd, "chainstate.json")
    wlf = P(dd).parent / "hardlink-witness" / "chainstate.link"
    if not csf.exists() or not wlf.exists() or wlf.is_symlink() or os.lstat(csf).st_nlink != 2 or not os.path.samefile(csf, wlf):
        sys.exit(98)
    if fault == "mutate_witness":
        wlf.rename(wlf.with_name("chainstate.link.moved"))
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
  row_count="$(grep -Ec '^PASS  .+exit=0' <<<"${LAST_OUT}")"; assert_eq "${row_count}" "25" "go-mode dry-run row count"
  assert_contains "${LAST_OUT}" "PASS: Go --dry-run profile" "go-mode dry-run pass banner"; assert_not_contains "${LAST_OUT}" "Go/Rust --dry-run parity" "go-mode dry-run omits dual banner"
  for spec in "bad_tip_absent|absent-chainstate: go projection differs" "bad_tip_stale|stale-chainstate: go projection differs" "sort_peers|f3-peers-csv-first: go projection differs" "mutate_datadir|healthy-run-1: go --dry-run mutated" "bad_cs_json|expectation error: failed to read store envelope" "bad_cs_b64|expectation error: invalid store payload" "mutate_witness|hardlinked chainstate lost its bytes, inode or link count"; do
    fault="${spec%%|*}"; need="${spec#*|}"; run_dry_run_box "${art_dir}" "${fault}" "${DEV_ENV}" --go -- "${dry_script}"
    assert_eq "${LAST_RC}" "1" "fault ${fault} exit status"; assert_contains "${LAST_ERR}" "${need}" "fault ${fault} stderr"; assert_not_contains "${LAST_ERR}" "Traceback" "fault ${fault} omits traceback"; assert_not_contains "${LAST_OUT}" "PASS: Go --dry-run profile" "fault ${fault} omits pass banner"
  done
  run_dry_run_box "${art_dir}" "rust_mismatch" "RUBIN_GO_ONLY=" "${dry_script}"
  assert_eq "${LAST_RC}" "1" "dual rust mismatch exit status"; assert_contains "${LAST_ERR}" "cross-client projection mismatch" "dual rust mismatch stderr"
  assert_eq "$(cat "${DRY_BUILD_LOG}")" $'dual|go\ndual|cargo' "dual rust mismatch build log"; assert_not_contains "${LAST_OUT}" "PASS: Go/Rust --dry-run parity" "dual rust mismatch omits pass banner"
  run_dry_run_box "${art_dir}" "sigterm_ro" "${DEV_ENV}" --go -- "${dry_script}"
  assert_eq "${LAST_RC}" "143" "sigterm mode-0500 exit status"; [[ -s "${DRY_RO_FILE}" ]] || fail "sigterm mode-0500 missing recorded path"
  ro_dir="$(cat "${DRY_RO_FILE}")"; ro_mode="$(python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "${ro_dir}")"; assert_eq "${ro_mode}" "0o700" "sigterm mode-0500 restores 0700"
  skip_bin="${TMP_ROOT}/dry-skip-bin"; mkdir -p "${skip_bin}"
  cat >"${TMP_ROOT}/dry-skip-stub.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${0##*/}:${DRY_SKIP_KIND:-}:${1:-}" in
  ln:ln:-s) exit 1 ;; ln:*) exec "${DRY_REAL_LN}" "$@" ;;
  id:id0:-u) echo 0 ;; id:id1:-u) if [[ -f "${DRY_ID_SEEN}" ]]; then echo 0; else : >"${DRY_ID_SEEN}"; echo 1000; fi ;; id:*) exec "${DRY_REAL_ID}" "$@" ;;
esac
EOF
  chmod +x "${TMP_ROOT}/dry-skip-stub.sh"; ln -sf "${TMP_ROOT}/dry-skip-stub.sh" "${skip_bin}/ln"; ln -sf "${TMP_ROOT}/dry-skip-stub.sh" "${skip_bin}/id"
  for spec in "ln|tip-header-dangling-symlink: symlinks are mandatory in Go-only mode" "id0|tip-header-mode-000: non-root uid is mandatory in Go-only mode" "id1|datadir-mode-0500: non-root uid is mandatory in Go-only mode"; do
    rm -f -- "${TMP_ROOT}/dry-id.seen"
    run_dry_run_box "${art_dir}" "" "PATH=${skip_bin}:${COLD_PATH}" "DRY_REAL_LN=$(type -P ln)" "DRY_REAL_ID=$(type -P id)" "DRY_SKIP_KIND=${spec%%|*}" "DRY_ID_SEEN=${TMP_ROOT}/dry-id.seen" "RUBIN_GO_ONLY=1" "${dry_script}"
    assert_eq "${LAST_RC}" "1" "go-only skip ${spec%%|*} exit status"; assert_contains "${LAST_ERR}" "${spec#*|}" "go-only skip ${spec%%|*} stderr"; assert_not_contains "${LAST_OUT}" "PASS:" "go-only skip ${spec%%|*} omits pass banner"
  done
}

run_lock_box() {
  local art_dir="$1" fault="$2"; shift 2; chmod -R u+rwx -- "${art_dir}" 2>/dev/null || true; rm -rf -- "${art_dir}" "${LOCK_BUILD_LOG}" "${LOCK_CALL_LOG}"
  run_with_env "${COLD_HOME}" "${LOCK_BIN_DIR}:${COLD_PATH}" "${HOST_OPENSSL_PREFIX}" "RUBIN_PROCESS_ARTIFACT_PARENT=${art_dir}" "LOCK_BUILD_LOG=${LOCK_BUILD_LOG}" "LOCK_CALL_LOG=${LOCK_CALL_LOG}" "LOCK_FAKE_BIN=${LOCK_FAKE_BIN}" "LOCK_FAKE_FAULT=${fault}" "LOCK_REAL_PY3=${LOCK_REAL_PY3}" "$@"
}

check_lock_call_log() {
  python3 - "$1" "$2" <<'PY' || fail "go-mode $1 call log assertions failed"
import pathlib, sys
mode = sys.argv[1]
try:
    lines = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
except (OSError, UnicodeError) as exc:
    raise SystemExit(f"cannot read call log: {exc}")
if mode == "datadir":
    for pre, suf in (("FILELOCK|challenger|", "/fixtures/reacquire/.rubin.lock|acquired"), ("FILELOCK|challenger|", "/fixtures/crash-reacquire/.rubin.lock|acquired"), ("NODE|legacy|", "/fixtures/readonly-no-lock")):
        if not any(line.startswith(pre) and line.endswith(suf) for line in lines):
            raise SystemExit(f"missing {pre}...{suf}")
    live = [line.split("|") for line in lines if line.endswith("/fixtures/live-go-holds-go")]
    refs = [idx for idx, p in enumerate(live) if p[:2] == ["NODE", "contender_refused"]]
    tail = live[refs[-1] + 1:] if refs else []
    tip_i = next((idx for idx, p in enumerate(tail) if p[:3] == ["RPC", "GET", "/get_tip"]), -1)
    snap_i = next((idx for idx, p in enumerate(tail) if p[:1] == ["SNAPSHOT"]), -1)
    term_i = next((idx for idx, p in enumerate(tail) if p[:2] == ["NODE", "sigterm"]), -1)
    if not refs or not (0 <= tip_i < snap_i < term_i) or tail[tip_i][-2] != tail[term_i][-2]:
        raise SystemExit(f"invalid post-refusal live sequence: {tail}")
else:
    for label in ("atomic-go-holder-go-writer", "atomic-go-holder-go-writer-alias"):
        ev = [line.split("|") for line in lines if line.endswith((f"/fixtures/{label}-physical", f"/fixtures/{label}-alias"))]
        posts = [idx for idx, p in enumerate(ev) if p[:3] == ["RPC", "POST", "/mine_next"]]
        win = ev[posts[0]:posts[1] + 1] if len(posts) == 2 else []
        terms = [p[-2] for p in (ev[posts[1] + 1:] if len(posts) == 2 else []) if p[:2] == ["NODE", "sigterm"]]
        seq = [tuple(p[:3]) if p[0] == "RPC" else (p[0],) for p in win]
        if seq != [("RPC", "POST", "/mine_next"), ("RPC", "GET", "/get_tip"), ("SNAPSHOT",), ("RPC", "POST", "/mine_next")] or {p[-2] for p in win if p[0] == "RPC"} != {win[0][-2]} or not terms or terms[0] != win[0][-2]:
            raise SystemExit(f"{label}: bad atomic writer sequence: {ev}")
PY
}

test_storage_lock_parity_modes_and_faults() {
  local box="${TMP_ROOT}/lock-box" lock_script art_dir="${TMP_ROOT}/lock-art" bash_bin bad marker spec mode fault need
  local -a art_roots
  LOCK_BIN_DIR="${box}/bin"; LOCK_REAL_PY3="$(type -P python3)"; LOCK_BUILD_LOG="${TMP_ROOT}/lock-build.log"; LOCK_CALL_LOG="${TMP_ROOT}/lock-call.log"; LOCK_FAKE_BIN="${TMP_ROOT}/lock-fake-bin.py"
  lock_script="${box}/scripts/test_node_storage_lock_parity.sh"; bash_bin="$(type -P bash)"
  mkdir -p "${box}/scripts" "${LOCK_BIN_DIR}"; cp "${REPO_ROOT}/scripts/test_node_storage_lock_parity.sh" "${REPO_ROOT}/scripts/devnet-process-common.sh" "${box}/scripts/"; chmod +x "${lock_script}"
  cat >"${LOCK_BIN_DIR}/python3" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ -z "${LOCK_CALL_LOG:-}" || $# -ne 2 || "${1:-}" != "-" || "${2:-}" != *"/fixtures/"* ]] || printf 'SNAPSHOT|%s\n' "$2" >>"${LOCK_CALL_LOG}"
exec "${LOCK_REAL_PY3}" "$@"
EOF
  cat >"${box}/scripts/dev-env.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mode="dual"; if [[ "${1:-}" == "--go" ]]; then mode="go"; shift; fi
if [[ "${1:-}" != "--" ]]; then exit 2; fi; shift; tool="${1:-}"
case "${tool}" in
  go) sub="build"; out=""; while [[ $# -gt 0 ]]; do if [[ "$1" == "test" && "${2:-}" == "-c" ]]; then sub="test-c"; fi; if [[ "$1" == "-o" ]]; then out="${2:-}"; fi; shift; done; printf '%s|go|%s\n' "${mode}" "${sub}" >>"${LOCK_BUILD_LOG}"; cp "${LOCK_FAKE_BIN}" "${out}" && chmod +x "${out}" ;;
  cargo) sub="${2:-}"; is_t=false; if [[ " $* " == *" --no-run "* ]]; then is_t=true; fi; out="${LOCK_FAKE_BIN}.${sub}"; printf '%s|cargo|%s\n' "${mode}" "${sub}" >>"${LOCK_BUILD_LOG}"; cp "${LOCK_FAKE_BIN}" "${out}" && chmod +x "${out}"; printf '{"reason":"compiler-artifact","target":{"name":"rubin-node","kind":["bin"]},"profile":{"test":%s},"executable":"%s"}\n' "${is_t}" "${out}" ;;
  *) exit 2 ;;
esac
EOF
  chmod +x "${box}/scripts/dev-env.sh" "${LOCK_BIN_DIR}/python3"
  cat >"${LOCK_FAKE_BIN}" <<'PY'
#!/usr/bin/env python3
import base64, binascii, errno, fcntl, http.server, json, os, pathlib, signal, stat, sys, time
P, LOG_PATH, FAULT, IS_RUST = pathlib.Path, os.environ.get("LOCK_CALL_LOG", ""), os.environ.get("LOCK_FAKE_FAULT", ""), "rust" in pathlib.Path(__file__).name
def log_call(line):
    if not LOG_PATH:
        return
    try:
        with open(LOG_PATH, "ab", buffering=0) as fh:
            fh.write((line + "\n").encode("utf-8"))
    except OSError:
        pass
def acquire_lock(path):
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError:
        return None, "invalid_or_unopenable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != 0 or st.st_nlink != 1:
            os.close(fd)
            return None, "invalid_or_unopenable"
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd, "acquired"
    except OSError as exc:
        os.close(fd)
        return None, ("contended" if isinstance(exc, BlockingIOError) or exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK) else "invalid_or_unopenable")
def env_json(obj):
    return json.dumps({"version": 1, "payload_b64": base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii"), "checksum": "0" * 64})
def env_read(path):
    try:
        env = json.loads(P(path).read_text(encoding="utf-8"))
        return json.loads(base64.b64decode(env["payload_b64"], validate=True))
    except (OSError, UnicodeError, ValueError, KeyError, binascii.Error, RecursionError) as exc:
        raise SystemExit(f"store read failed: {exc}")
def write_blocks(dd, canonical):
    try:
        for sub, ext in (("blocks", "bin"), ("headers", "bin"), ("undo", "json")):
            P(dd, "blockstore", sub).mkdir(parents=True, exist_ok=True)
            for h in canonical:
                entry = P(dd, "blockstore", sub, f"{h}.{ext}")
                if not entry.exists():
                    entry.write_text(f"data-{h}", encoding="utf-8")
        P(dd, "blockstore", "index.json").write_text(env_json({"canonical": canonical}), encoding="utf-8")
        P(dd, "chainstate.json").write_text(env_json({"version": 2, "has_tip": True, "height": len(canonical) - 1, "tip_hash": canonical[-1]}), encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise SystemExit(f"store write failed: {exc}")
if "filelock" in P(__file__).name:
    pfx = "RUBIN_FILE_LOCK_PROTOCOL_" if IS_RUST else "RUBIN_FILELOCK_PROTOCOL_"
    mode, lp = os.environ.get(f"{pfx}MODE", ""), os.environ.get(f"{pfx}LOCK_PATH", "")
    fd, out = acquire_lock(lp)
    log_call(f"FILELOCK|{mode}|{lp}|{out}")
    try:
        if mode == "holder":
            if fd is None:
                sys.exit(1)
            P(os.environ[f"{pfx}READY_PATH"]).write_text("ready\n", encoding="utf-8")
            rel, end = os.environ[f"{pfx}RELEASE_PATH"], time.monotonic() + 30.0
            while not os.path.exists(rel) and time.monotonic() < end:
                time.sleep(0.005)
            sys.exit(0 if os.path.exists(rel) else 1)
        P(os.environ[f"{pfx}RESULT_PATH"]).write_text(out + "\n", encoding="utf-8")
    except (KeyError, OSError):
        sys.exit(1)
    finally:
        if fd is not None:
            os.close(fd)
    sys.exit(0)
try:
    args, flags = sys.argv[1:], set(sys.argv[1:])
    dd = args[args.index("--datadir") + 1]
    mblk = int(args[args.index("--mine-blocks") + 1]) if "--mine-blocks" in args else 0
except (ValueError, IndexError):
    sys.exit(2)
bn = P(dd).name
tipflip = P(os.environ.get("RUBIN_PROCESS_ARTIFACT_PARENT", "."), f"{bn}.tipflip")
def touch_tipflip():
    try:
        tipflip.write_text("1", encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"tipflip write failed: {exc}")
if "--dry-run" in flags:
    log_call(f"NODE|dry-run|{dd}")
    print(json.dumps({"data_dir": dd}) + "\nblockstore: ok")
    sys.exit(0)
if "--legacy-exposure-scan" in flags:
    log_call(f"NODE|legacy|{dd}")
    print(json.dumps({"status": "bad"} if (FAULT == "bad_legacy_no_lock" and bn == "readonly-no-lock") else {"report_version": 1}))
    sys.exit(0)
if FAULT == "race_both_zero" and bn.startswith("create-race-"):
    sys.exit(0)
if "--create-store" in flags:
    try:
        P(dd).mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"datadir create failed: {exc}")
lock_fd, _ = acquire_lock(str(P(dd, ".rubin.lock")))
if lock_fd is None:
    if FAULT == "contender_mutates" and bn == "live-go-holds-go":
        try:
            P(dd, "mutated.tmp").write_text("x", encoding="utf-8")
        except OSError:
            pass
    if FAULT == "tip_changes_datadir":
        touch_tipflip()
    log_call(f"NODE|contender_refused|{dd}")
    sys.stderr.write(f"datadir is already in use by another rubin-node: {dd}\n")
    sys.exit(2)
srv = None
try:
    if "--create-store" in flags:
        if P(dd, "blockstore").exists():
            sys.stderr.write(f"blockstore create failed: blockstore root already exists: {dd}/blockstore\n")
            sys.exit(2)
        scratch = P(dd, ".rubin-atomic-write.tmp")
        if scratch.exists() or scratch.is_symlink():
            scratch.unlink()
        write_blocks(dd, [f"{k:064x}" for k in range(1, max(1, mblk) + 1)])
    else:
        for rel in ("", "blockstore", "blockstore/blocks", "blockstore/headers", "blockstore/undo"):
            parent = P(dd, rel) if rel else P(dd)
            if not parent.is_dir():
                continue
            scratch, alock = parent / ".rubin-atomic-write.tmp", parent / ".rubin-atomic-write.lock"
            if scratch.exists() or scratch.is_symlink():
                if FAULT == "reclaim_corrupt_dest" and not rel and os.lstat(scratch).st_nlink > 1:
                    scratch.write_bytes(b"corrupt")
                scratch.unlink()
            if not alock.exists():
                alock.write_bytes(b"")
    if "--mine-exit" in flags:
        sys.exit(0)
    canonical = env_read(P(dd, "blockstore", "index.json"))["canonical"]
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            return
        def send_json(self, code, obj):
            try:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass
        def do_GET(self):
            if self.path != "/get_tip":
                return self.send_json(404, {"error": "not found"})
            log_call(f"RPC|GET|/get_tip|{os.getpid()}|{dd}")
            h = len(canonical) - 1
            self.send_json(200, {"has_tip": True, "height": h, "tip_hash": "f" * 64 if tipflip.exists() else canonical[-1], "best_known_height": h, "in_ibd": False})
        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n > 0:
                    self.rfile.read(n)
            except (ValueError, OSError):
                pass
            if self.path != "/mine_next":
                return self.send_json(404, {"error": "not found"})
            log_call(f"RPC|POST|/mine_next|{os.getpid()}|{dd}")
            afd, _ = acquire_lock(str(P(dd, "blockstore", "blocks", ".rubin-atomic-write.lock")))
            if afd is None:
                if FAULT == "tip_changes_atomic":
                    touch_tipflip()
                msg = f"atomic write lock failed: {dd}/blockstore/blocks/{len(canonical) + 1:064x}.bin: before_namespace_commit create_if_absent contended"
                if IS_RUST or FAULT == "go_refusal_422":
                    return self.send_json(422, {"mined": False, "error": msg})
                return self.send_json(503, {"mined": False, "commit_state": "not_committed", "error": msg + (" persistence fault" if FAULT == "persistence_fault_503" else "")})
            try:
                for _ in range(2 if FAULT == "retry_skip_two" else 1):
                    canonical.append(f"{len(canonical) + 1:064x}")
                write_blocks(dd, canonical)
            finally:
                os.close(afd)
            self.send_json(200, {"mined": True, "height": len(canonical) - 1, "block_hash": canonical[-1], "timestamp": 1700000000, "nonce": 1, "tx_count": 1, **({} if IS_RUST else {"commit_state": "committed"})})
    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    signal.signal(signal.SIGTERM, lambda *_: (log_call(f"NODE|sigterm|{os.getpid()}|{dd}"), sys.exit(0)))
    print(f"rpc: listening=127.0.0.1:{srv.server_address[1]}", flush=True)
    srv.serve_forever()
except (OSError, ValueError) as exc:
    raise SystemExit(f"fake node failed: {exc}")
finally:
    try:
        if srv is not None:
            srv.server_close()
    finally:
        os.close(lock_fd)
PY
  for bad in invalid 0; do
    rm -rf -- "${art_dir}" "${LOCK_BUILD_LOG}" "${LOCK_CALL_LOG}"
    run_in_env "PATH=" "RUBIN_GO_ONLY=${bad}" "RUBIN_PROCESS_ARTIFACT_PARENT=${art_dir}" "LOCK_BUILD_LOG=${LOCK_BUILD_LOG}" "${bash_bin}" "${lock_script}" bad-mode
    assert_eq "${LAST_RC}" "2" "invalid RUBIN_GO_ONLY=${bad} lock exit status"; assert_eq "${LAST_OUT}" "" "invalid RUBIN_GO_ONLY=${bad} lock stdout"
    assert_contains "${LAST_ERR}" "RUBIN_GO_ONLY" "invalid RUBIN_GO_ONLY=${bad} lock stderr"; assert_file_absent "${art_dir}" "invalid RUBIN_GO_ONLY=${bad} skips artifact dir"; assert_file_absent "${LOCK_BUILD_LOG}" "invalid RUBIN_GO_ONLY=${bad} skips build"
  done
  run_lock_box "${art_dir}" "" "${DEV_ENV}" --go -- "${lock_script}"
  assert_eq "${LAST_RC}" "2" "missing lock mode exit status"; assert_eq "${LAST_OUT}" "" "missing lock mode stdout"
  assert_contains "${LAST_ERR}" "usage:" "missing lock mode stderr"; assert_file_absent "${art_dir}" "missing lock mode skips artifact dir"; assert_file_absent "${LOCK_BUILD_LOG}" "missing lock mode skips build"
  run_lock_box "${art_dir}" "" "${DEV_ENV}" --go -- "${lock_script}" bad-mode
  assert_eq "${LAST_RC}" "2" "invalid lock mode exit status"; assert_eq "${LAST_OUT}" "" "invalid lock mode stdout"
  assert_contains "${LAST_ERR}" "usage:" "invalid lock mode stderr"; assert_file_absent "${art_dir}" "invalid lock mode skips artifact dir"; assert_file_absent "${LOCK_BUILD_LOG}" "invalid lock mode skips build"
  run_lock_box "${art_dir}" "" "KEEP_TMP=1" "${DEV_ENV}" --go -- "${lock_script}" datadir
  assert_eq "${LAST_RC}" "0" "go-mode datadir baseline exit status"; assert_eq "$(cat "${LOCK_BUILD_LOG}")" $'go|go|build\ngo|go|test-c' "go-mode datadir build log"
  assert_contains "${LAST_OUT}" "PASS: go storage lock profile (datadir)" "go-mode datadir pass banner"; assert_not_contains "${LAST_OUT}" "parity" "go-mode datadir omits parity"
  art_roots=("${art_dir}"/rubin-go-storage-lock.*); assert_eq "${#art_roots[@]}" "1" "go-mode datadir preserved root count"; [[ -d "${art_roots[0]}" ]] || fail "go-mode datadir missing preserved root"
  for marker in create-race-go-a-b.go-a create-race-go-a-b.go-b create-race-go-b-a.go-b create-race-go-b-a.go-a; do
    [[ -f "${art_roots[0]}/markers/${marker}.race.ready" ]] || fail "go-mode datadir missing race marker ${marker}"
  done
  rm -rf -- "${art_dir}"
  check_lock_call_log datadir "${LOCK_CALL_LOG}"
  run_lock_box "${art_dir}" "" "${DEV_ENV}" --go -- "${lock_script}" atomic-parent
  assert_eq "${LAST_RC}" "0" "go-mode atomic-parent baseline exit status"; assert_eq "$(cat "${LOCK_BUILD_LOG}")" $'go|go|build\ngo|go|test-c' "go-mode atomic-parent build log"
  assert_contains "${LAST_OUT}" "PASS: go storage lock profile (atomic-parent)" "go-mode atomic-parent pass banner"; assert_not_contains "${LAST_OUT}" "parity" "go-mode atomic-parent omits parity"
  check_lock_call_log atomic-parent "${LOCK_CALL_LOG}"
  for spec in "datadir|race_both_zero|race exits must be exactly one 0 and one 2" \
    "datadir|contender_mutates|contender changed held datadir" 'datadir|bad_legacy_no_lock|output missing "report_version"' \
    "datadir|tip_changes_datadir|holder tip changed across contender refusal" "atomic-parent|tip_changes_atomic|tip changed across refused mine_next" \
    "atomic-parent|go_refusal_422|refusal HTTP disposition/root/keys changed" "atomic-parent|persistence_fault_503|atomic writer took the wrong refusal path" \
    "atomic-parent|retry_skip_two|retry is not exactly one bound transition" "atomic-parent|reclaim_corrupt_dest|unlinking hardlink scratch changed live destination bytes"; do
    IFS='|' read -r mode fault need <<<"${spec}"
    run_lock_box "${art_dir}" "${fault}" "${DEV_ENV}" --go -- "${lock_script}" "${mode}"
    assert_eq "${LAST_RC}" "1" "lock fault ${fault} exit status"; assert_contains "${LAST_ERR}" "${need}" "lock fault ${fault} stderr"
    assert_not_contains "${LAST_ERR}" "Traceback" "lock fault ${fault} omits traceback"; assert_not_contains "${LAST_OUT}" "PASS: go storage lock profile (${mode})" "lock fault ${fault} omits pass banner"
  done
  for mode in datadir atomic-parent; do
    run_lock_box "${art_dir}" "" "RUBIN_GO_ONLY=" "${lock_script}" "${mode}"
    assert_eq "${LAST_RC}" "0" "dual-mode ${mode} exit status"; assert_contains "${LAST_OUT}" "PASS: storage lock parity (${mode})" "dual-mode ${mode} pass banner"
    assert_eq "$(cat "${LOCK_BUILD_LOG}")" $'dual|go|build\ndual|go|test-c\ndual|cargo|build\ndual|cargo|test' "dual-mode ${mode} build log"
  done
  chmod -R u+rwx -- "${art_dir}" 2>/dev/null || true; rm -rf -- "${art_dir}"
}

run_rpc_box() {
  local fault="$1"; shift; rm -rf -- "${RPC_BUILD_LOG}" "${RPC_CALL_LOG}" "${RPC_STATE_DIR}"; mkdir -p "${RPC_STATE_DIR}"
  run_with_env "${COLD_HOME}" "${RPC_BOX_PATH}" "${HOST_OPENSSL_PREFIX}" "RPC_BUILD_LOG=${RPC_BUILD_LOG}" "RPC_CALL_LOG=${RPC_CALL_LOG}" "RPC_STATE_DIR=${RPC_STATE_DIR}" "RPC_FAKE_BIN=${RPC_FAKE_BIN}" "RPC_FAKE_FAULT=${fault}" "$@"
}
make_rpc_box() {
  local box="${TMP_ROOT}/rpc-box"
  RPC_BIN_DIR="${box}/bin"; RPC_BOX_PATH="${RPC_BIN_DIR}:${COLD_PATH}"; RPC_BUILD_LOG="${TMP_ROOT}/rpc-build.log"; RPC_CALL_LOG="${TMP_ROOT}/rpc-call.log"; RPC_STATE_DIR="${TMP_ROOT}/rpc-state"; RPC_FAKE_BIN="${TMP_ROOT}/rpc-fake-bin.py"
  RPC_SCRIPT="${box}/scripts/devnet-rpc-parity-smoke.sh"
  mkdir -p "${box}/scripts" "${RPC_BIN_DIR}" "${box}/clients/rust/target/debug"
  cp "${REPO_ROOT}/scripts/devnet-rpc-parity-smoke.sh" "${REPO_ROOT}/scripts/devnet-process-common.sh" "${box}/scripts/"; chmod +x "${RPC_SCRIPT}"
  cat >"${box}/scripts/dev-env.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ -z "${LAUNCHER_LOG:-}" ]] || "${LAUNCHER_RECORDER}" "$@"
mode="dual"; [[ "${1:-}" != "--go" ]] || { mode="go"; shift; }
[[ "${1:-}" == "--" ]] || exit 2; shift; tool="${1:-}"
if [[ "${tool}" == *fips-preflight.sh ]]; then printf 'FIPS_PREFLIGHT|%s\n' "${mode}" >>"${RPC_BUILD_LOG}"; echo "OK: fips-preflight"; exit "${STUB_FIPS_RC:-0}"; fi
if [[ "${RUBIN_OPENSSL_FIPS_MODE:-off}" == "only" && "${RUBIN_OPENSSL_SKIP_FIPS_GUARD:-0}" != "1" ]]; then echo "[dev-env] enforcing FIPS-only runtime guard via fips-preflight.sh"; fi
case "${tool}" in
  go) if [[ " $* " == *" run "* ]]; then printf '%s|go|run|keygen\n' "${mode}" >>"${RPC_BUILD_LOG}"; printf '{"from_der_hex":"aa","mine_address_hex":"bb","to_address_hex":"cc"}\n'; else out=""; while [[ $# -gt 0 ]]; do [[ "$1" != "-o" ]] || out="${2:-}"; shift; done; printf '%s|go|build|%s\n' "${mode}" "${out##*/}" >>"${RPC_BUILD_LOG}"; cp "${RPC_FAKE_BIN}" "${out}" && chmod +x "${out}"; fi ;;
  bash|cargo) printf '%s|cargo|rubin-node\n' "${mode}" >>"${RPC_BUILD_LOG}"; dst="$(dirname "${BASH_SOURCE[0]}")/../clients/rust/target/debug/rubin-node"; cp "${RPC_FAKE_BIN}" "${dst}" && chmod +x "${dst}" ;;
  *) exit 2 ;;
esac
EOF
  cat >"${RPC_BIN_DIR}/lsof" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${RPC_FAKE_FAULT:-}" != "receiver_exits" ]] || exit 1
pid=""; while [[ $# -gt 0 ]]; do [[ "$1" != "-p" ]] || pid="${2:-}"; shift; done
rpc_addr="$(cat "${RPC_STATE_DIR}/peer-${pid}.txt")"; port="${rpc_addr##*:}"
p1=19111; [[ "${port}" != "19111" ]] || p1=19112; p2=19113; [[ "${port}" != "19113" ]] || p2=19114
printf 'p%s\nn%s\nn127.0.0.1:%s\n' "${pid}" "${rpc_addr}" "${p1}"; [[ "${RPC_FAKE_FAULT:-}" != "ambiguous_p2p" ]] || printf 'n127.0.0.1:%s\n' "${p2}"; [[ -z "${RPC_CALL_LOG:-}" ]] || printf 'LSOF_P2P|127.0.0.1:%s\n' "${p1}" >>"${RPC_CALL_LOG}"
EOF
  chmod +x "${box}/scripts/dev-env.sh" "${RPC_BIN_DIR}/lsof"
  cat >"${RPC_FAKE_BIN}" <<'PY'
#!/usr/bin/env python3
import json, os, pathlib, signal, socket, sys
P, LOG, SD, FAULT = pathlib.Path, os.environ.get("RPC_CALL_LOG", ""), pathlib.Path(os.environ["RPC_STATE_DIR"]), os.environ.get("RPC_FAKE_FAULT", "")
def log(line):
    try:
        with open(LOG, "ab", buffering=0) as fh:
            fh.write((line + "\n").encode("utf-8"))
    except OSError:
        pass
args = sys.argv[1:]
OK = ["rubin_node_mempool_txs 1", 'rubin_node_submit_tx_total{result="accepted"} 1']
BAD = {
    "receiver_missing_accepted": [OK[0], 'rubin_node_submit_tx_total{result="rejected"} 0'],
    "receiver_mempool_zero": ["rubin_node_mempool_txs 0", OK[1]],
    "receiver_dup_metric": ["rubin_node_mempool_txs 0", OK[0], OK[1]],
    "receiver_prefixed_metric": ["rubin_node_mempool_txs 0", "fake_rubin_node_mempool_txs 1", OK[1]],
}
extra_socks = []
try:
    if "txgen" in P(__file__).name:
        log(f"TXGEN|--submit-to={args[args.index('--submit-to') + 1]}")
        print("deadbeef")
        sys.exit(0)
    dd, peer = args[args.index("--datadir") + 1], (args[args.index("--peer") + 1] if "--peer" in args else "")
    if "--mine-exit" in args:
        if os.environ.get("LAUNCHER_LOG"):
            os.execv(os.environ["LAUNCHER_RECORDER"], ["recorder", "mine"])
        P(dd, "mined.flag").write_text("101", encoding="utf-8")
        sys.exit(0)
    role = "receiver" if "--create-store" in args else ("donor" if peer else "reopen")
    if role == "receiver":
        log(f"RECEIVER_EMPTY|{0 if os.listdir(dd) else 1}")
        P(dd, "receiver.flag").write_text("ok", encoding="utf-8")
    with socket.create_server(("127.0.0.1", 0)) as sock:
        sock.settimeout(60.0)
        addr = f"127.0.0.1:{sock.getsockname()[1]}"
        if role == "receiver":
            (SD / f"peer-{os.getpid()}.txt").write_text(addr, encoding="utf-8")
            if FAULT in ("procfs_ok", "procfs_ambiguous"):
                for _ in range(2 if FAULT == "procfs_ambiguous" else 1):
                    psock = socket.create_server(("127.0.0.1", 0))
                    extra_socks.append(psock)
                    log(f"P2P_BOUND|127.0.0.1:{psock.getsockname()[1]}")
        elif role == "reopen":
            (SD / "reopened.flag").write_text("1", encoding="utf-8")
        banner = next(SD.glob("peer-*.txt")).read_text(encoding="utf-8") if (role == "reopen" and FAULT == "reopen_same_rpc") else addr
        log(f"NODE|{role}|{addr}|{peer}")
        log(f"PID|{role}|{os.getpid()}")
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(1 if (role == "receiver" and FAULT == "bad_shutdown") else 0))
        if "rust" in P(__file__).name:
            print(f"p2p: listening=127.0.0.1:{19111 if sock.getsockname()[1] != 19111 else 19112}", flush=True)
        print(f"rpc: listening={banner}", flush=True)
        if FAULT == "receiver_exits" and role == "receiver":
            sys.exit(1)
        if FAULT == "cancel_sigterm" and role == "donor":
            os.kill(os.getppid(), signal.SIGTERM)
        while True:
            conn, _ = sock.accept()
            with conn:
                try:
                    conn.settimeout(5.0)
                    req = conn.recv(4096).decode("ascii", errors="ignore").split()
                    path = req[1] if len(req) > 1 else ""
                    if path == "/get_tip":
                        h = "b" * 64 if ((role == "receiver" and FAULT == "receiver_hash_mismatch") or (FAULT == "both_reopen_hash_changed" and (SD / "reopened.flag").exists())) else "a" * 64
                        res = ("200 OK", "application/json", json.dumps({"has_tip": True, "height": 101, "tip_hash": h}).encode("utf-8"))
                    elif path == "/peers":
                        log(f"PEERS|{role}|{addr}")
                        if FAULT == "nonempty_peers":
                            body = {"count": 1, "peers": [{"addr": "127.0.0.1:19111"}]} if role == "receiver" else {"count": 0, "peers": None}
                        else:
                            body = {"count": 0, "peers": []}
                        res = ("200 OK", "application/json", json.dumps(body).encode("utf-8"))
                    elif path == "/metrics":
                        log(f"METRICS|{role}|{addr}")
                        rows = ["rubin_node_tip_height 101", "rubin_node_best_known_height 101", "rubin_node_in_ibd 0", "rubin_node_peer_count 0", 'rubin_node_rpc_requests_total{route="/get_tip",status="200"} 1'] + (BAD.get(FAULT, OK) if role == "receiver" else OK)
                        res = ("200 OK", "text/plain", ("\n".join(rows) + "\n").encode("utf-8"))
                    else:
                        res = ("404 Not Found", "text/plain", b"")
                    conn.sendall(f"HTTP/1.1 {res[0]}\r\nContent-Type: {res[1]}\r\nContent-Length: {len(res[2])}\r\nConnection: close\r\n\r\n".encode("ascii") + res[2])
                except OSError:
                    continue
except (OSError, ValueError, IndexError, StopIteration) as exc:
    raise SystemExit(f"fake rpc node failed: {exc}")
finally:
    for psock in extra_socks:
        psock.close()
PY
}
test_rpc_smoke_modes_and_faults() {
  local rpc_script rpc_tmp="${TMP_ROOT}/rpc-invalid-tmp" bash_bin bad spec fault need t0 log_text tag role p no_lsof_bin no_lsof_path entry bad_rm_bin bad_rm_tmp
  local -a path_entries=()
  make_rpc_box; rpc_script="${RPC_SCRIPT}"; bash_bin="$(type -P bash)"
  for bad in invalid 0; do
    rm -rf -- "${rpc_tmp}" "${RPC_BUILD_LOG}"; mkdir -p "${rpc_tmp}"
    run_in_env "PATH=" "TMPDIR=${rpc_tmp}" "RUBIN_GO_ONLY=${bad}" "RPC_BUILD_LOG=${RPC_BUILD_LOG}" "${bash_bin}" "${rpc_script}"
    assert_eq "${LAST_RC}" "2" "invalid RUBIN_GO_ONLY=${bad} rpc exit status"; assert_eq "${LAST_OUT}" "" "invalid RUBIN_GO_ONLY=${bad} rpc stdout"
    assert_contains "${LAST_ERR}" "RUBIN_GO_ONLY" "invalid RUBIN_GO_ONLY=${bad} rpc stderr"; assert_file_absent "${RPC_BUILD_LOG}" "invalid RUBIN_GO_ONLY=${bad} rpc skips build"; assert_eq "$(find "${rpc_tmp}" -mindepth 1 -maxdepth 1)" "" "invalid RUBIN_GO_ONLY=${bad} rpc skips mktemp"
  done
  run_rpc_box "" "${DEV_ENV}" --go -- "${rpc_script}"
  assert_eq "${LAST_RC}" "0" "go-mode rpc baseline exit status"; assert_contains "${LAST_OUT}" "PASS: Go devnet RPC smoke matched tip" "go-mode rpc pass banner"
  assert_not_contains "${LAST_OUT}" "parity" "go-mode rpc omits parity"; assert_not_contains "${LAST_OUT}" "Rust" "go-mode rpc omits Rust"
  assert_eq "$(cat "${RPC_BUILD_LOG}")" $'go|go|build|rubin-node-go\ngo|go|build|rubin-txgen\ngo|go|run|keygen' "go-mode rpc build log"
  python3 - "${RPC_CALL_LOG}" <<'PY' || fail "go-mode rpc call log assertions failed"
import pathlib, sys
try:
    ls = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
except (OSError, UnicodeError) as exc:
    raise SystemExit(f"cannot read rpc call log: {exc}")
ps = [ln.split("|") for ln in ls]
nd = {p[1]: p[2] for p in ps if p[0] == "NODE"}
dp, lp = [p[3] for p in ps if p[:2] == ["NODE", "donor"]], [p[1] for p in ps if p[0] == "LSOF_P2P"]
exp = [nd.get("reopen"), nd.get("receiver")]
tx_idx = [i for i, ln in enumerate(ls) if ln.startswith("TXGEN|--submit-to=")]
pr_reopen = [i for i, ln in enumerate(ls) if ln == f"PEERS|reopen|{exp[0]}"]
pr_recv = [i for i, ln in enumerate(ls) if ln == f"PEERS|receiver|{exp[1]}"]
if (
    "RECEIVER_EMPTY|1" not in ls or None in exp or exp[0] == exp[1] or len(dp) != 1 or not lp or dp[0] != lp[-1] or dp[0] == nd["receiver"]
    or [ls[i].split("=", 1)[1] for i in tx_idx] != exp or [p[2] for p in ps if p[0] == "METRICS"] != exp
    or not pr_reopen or not pr_recv or not (pr_reopen[0] < tx_idx[0] and pr_recv[0] < tx_idx[0])
):
    raise SystemExit(f"unexpected call log: {ls}")
PY
  for spec in "receiver_hash_mismatch|tip mismatch:" "both_reopen_hash_changed|tip changed after Go reopen:" "receiver_missing_accepted|accepted submit counter" "receiver_mempool_zero|mempool metric" "receiver_dup_metric|mempool metric" "receiver_prefixed_metric|mempool metric" "reopen_same_rpc|reused peer RPC address" "ambiguous_p2p|ambiguous p2p listen addresses" "receiver_exits|exited before p2p listen address resolved" "nonempty_peers|timeout waiting for /peers isolation" "bad_shutdown|could not stop background node"; do
    fault="${spec%%|*}"; need="${spec#*|}"; t0="${SECONDS}"; run_rpc_box "${fault}" "${DEV_ENV}" --go -- "${rpc_script}"
    assert_eq "${LAST_RC}" "1" "rpc fault ${fault} exit status"; assert_contains "${LAST_ERR}" "${need}" "rpc fault ${fault} stderr"
    assert_not_contains "${LAST_ERR}" "Traceback" "rpc fault ${fault} omits traceback"; assert_not_contains "${LAST_OUT}" "PASS:" "rpc fault ${fault} omits pass banner"
    [[ "${fault}" != "ambiguous_p2p" && "${fault}" != "receiver_exits" ]] || assert_not_contains "$(cat "${RPC_CALL_LOG}")" "NODE|donor|" "${fault} stops before donor"
    [[ "${fault}" != "nonempty_peers" ]] || assert_not_contains "$(cat "${RPC_CALL_LOG}")" "TXGEN|--submit-to=" "nonempty_peers stops before txgen"
    [[ "${fault}" != "receiver_exits" ]] || (( SECONDS - t0 <= 15 )) || fail "receiver_exits did not fail fast ($((SECONDS - t0))s)"
  done
  run_rpc_box "cancel_sigterm" "${DEV_ENV}" --go -- "${rpc_script}"
  assert_eq "${LAST_RC}" "143" "cancel_sigterm exit status"; assert_not_contains "${LAST_OUT}" "PASS:" "cancel_sigterm omits pass banner"
  log_text="$(cat "${RPC_CALL_LOG}")"; assert_contains "${log_text}" "PID|receiver|" "cancel_sigterm logs receiver pid"; assert_contains "${log_text}" "PID|donor|" "cancel_sigterm logs donor pid"
  while IFS='|' read -r tag role p; do
    [[ "${tag}" == "PID" ]] || continue
    [[ "${p}" =~ ^[0-9]+$ ]] || fail "cancel_sigterm logged invalid ${role} pid: ${p}"
    if kill -0 "${p}" 2>/dev/null; then kill "${p}" 2>/dev/null || true; fail "cancel_sigterm left ${role} pid ${p} alive"; fi
  done <"${RPC_CALL_LOG}"
  bad_rm_bin="${TMP_ROOT}/rpc-bad-rm-bin"; bad_rm_tmp="${TMP_ROOT}/rpc-bad-rm-tmp"
  rm -rf -- "${bad_rm_bin}" "${bad_rm_tmp}"; mkdir -p "${bad_rm_bin}" "${bad_rm_tmp}"
  cat >"${bad_rm_bin}/rm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case " $* " in *rubin-devnet-rpc-go.*|*rubin-devnet-rpc-parity.*) exit 1 ;; esac
exec "${RPC_REAL_RM}" "$@"
EOF
  chmod +x "${bad_rm_bin}/rm"
  RPC_BOX_PATH="${bad_rm_bin}:${RPC_BIN_DIR}:${COLD_PATH}"
  run_rpc_box "" "TMPDIR=${bad_rm_tmp}" "RPC_REAL_RM=$(type -P rm)" "RUBIN_GO_ONLY=1" "${rpc_script}"
  RPC_BOX_PATH="${RPC_BIN_DIR}:${COLD_PATH}"
  assert_eq "${LAST_RC}" "1" "bad_rm exit status"
  [[ -n "$(find "${bad_rm_tmp}" -mindepth 1 -maxdepth 1 -name 'rubin-devnet-rpc-go.*')" ]] || fail "bad_rm did not intercept temp root removal"
  rm -rf -- "${bad_rm_tmp}"
  no_lsof_bin="${TMP_ROOT}/rpc-no-lsof-bin"; rm -rf -- "${no_lsof_bin}"; mkdir -p "${no_lsof_bin}"
  for entry in bash env python3 dirname mktemp rm cp mkdir find grep awk tail tr basename sleep chmod cat ps; do
    p="$(PATH="${COLD_PATH}:/usr/bin:/bin"; hash -r; type -P "${entry}" 2>/dev/null || true)"
    [[ -z "${p}" ]] || ln -sf "${p}" "${no_lsof_bin}/${entry}"
  done
  no_lsof_path="${no_lsof_bin}"; IFS=':' read -r -a path_entries <<< "${COLD_PATH}"
  if [[ ${#path_entries[@]} -gt 0 ]]; then
    for entry in "${path_entries[@]}"; do
      [[ -n "${entry}" && "${entry%/}" != "${RPC_BIN_DIR%/}" && "${entry%/}" != "/usr/sbin" && ! -x "${entry}/lsof" ]] || continue
      no_lsof_path="${no_lsof_path}:${entry}"
    done
  fi
  (PATH="${no_lsof_path}"; hash -r; ! command -v lsof >/dev/null 2>&1) || fail "no_lsof_path still resolves lsof"
  if [[ ! -d /proc/$$ ]]; then
    RPC_BOX_PATH="${no_lsof_path}"; run_rpc_box "" "RUBIN_GO_ONLY=1" "${rpc_script}"; RPC_BOX_PATH="${RPC_BIN_DIR}:${COLD_PATH}"
    assert_eq "${LAST_RC}" "1" "no-lsof probe exit status"; assert_contains "${LAST_ERR}" "unavailable socket ownership evidence" "no-lsof probe stderr"
    assert_not_contains "${LAST_OUT}" "PASS:" "no-lsof probe omits pass banner"; assert_not_contains "$(cat "${RPC_CALL_LOG}")" "NODE|donor|" "no-lsof probe stops before donor"
  else
    RPC_BOX_PATH="${no_lsof_path}"; run_rpc_box "procfs_ok" "RUBIN_GO_ONLY=1" "${rpc_script}"; RPC_BOX_PATH="${RPC_BIN_DIR}:${COLD_PATH}"
    assert_eq "${LAST_RC}" "0" "procfs_ok exit status"; assert_contains "${LAST_OUT}" "PASS: Go devnet RPC smoke matched tip" "procfs_ok pass banner"
    python3 - "${RPC_CALL_LOG}" <<'PY' || fail "procfs_ok peer address check failed"
import pathlib, sys
try:
    ps = [ln.split("|") for ln in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()]
except (OSError, UnicodeError) as exc:
    raise SystemExit(f"cannot read procfs_ok call log: {exc}")
bound = [p[1] for p in ps if p[0] == "P2P_BOUND" and len(p) > 1]
donor = [p[3] for p in ps if p[:2] == ["NODE", "donor"] and len(p) > 3]
if len(bound) != 1 or donor != bound:
    raise SystemExit(f"procfs_ok peer mismatch: bound={bound} donor={donor}")
PY
    RPC_BOX_PATH="${no_lsof_path}"; run_rpc_box "procfs_ambiguous" "RUBIN_GO_ONLY=1" "${rpc_script}"; RPC_BOX_PATH="${RPC_BIN_DIR}:${COLD_PATH}"
    assert_eq "${LAST_RC}" "1" "procfs_ambiguous exit status"; assert_contains "${LAST_ERR}" "ambiguous p2p listen addresses" "procfs_ambiguous stderr"
    assert_not_contains "${LAST_OUT}" "PASS:" "procfs_ambiguous omits pass banner"; assert_not_contains "$(cat "${RPC_CALL_LOG}")" "NODE|donor|" "procfs_ambiguous stops before donor"
  fi
  run_rpc_box "" "RUBIN_GO_ONLY=" "${rpc_script}"
  assert_eq "${LAST_RC}" "0" "dual-mode rpc baseline exit status"; assert_contains "${LAST_OUT}" "PASS: Go/Rust devnet RPC parity smoke matched tip" "dual-mode rpc pass banner"; assert_contains "$(cat "${RPC_BUILD_LOG}")" "dual|cargo|rubin-node" "dual-mode rpc builds rust"
  run_rpc_box "" "RUBIN_GO_ONLY=1" "RUBIN_OPENSSL_FIPS_MODE=only" "${rpc_script}"
  assert_eq "${LAST_RC}" "0" "fips-only rpc exit status"; assert_contains "${LAST_OUT}" "PASS: Go devnet RPC smoke matched tip" "fips-only rpc pass banner"; assert_contains "${LAST_ERR}" "OK: fips-preflight" "fips-only rpc preflight stderr"; assert_not_contains "${LAST_OUT}" "OK: fips-preflight" "fips-only rpc preflight omits stdout"
  assert_eq "$(cat "${RPC_BUILD_LOG}")" $'go|go|build|rubin-node-go\ngo|go|build|rubin-txgen\nFIPS_PREFLIGHT|go\ngo|go|run|keygen' "fips-only rpc build log"
  run_rpc_box "" "RUBIN_GO_ONLY=1" "RUBIN_OPENSSL_FIPS_MODE=only" "STUB_FIPS_RC=19" "${rpc_script}"
  assert_eq "${LAST_RC}" "19" "fips-fail rpc exit status"; assert_contains "$(cat "${RPC_BUILD_LOG}")" "FIPS_PREFLIGHT|go" "fips-fail rpc logs preflight"; assert_not_contains "$(cat "${RPC_BUILD_LOG}")" "go|run|keygen" "fips-fail rpc stops before keygen"; assert_not_contains "${LAST_OUT}" "PASS:" "fips-fail rpc omits pass banner"; assert_file_absent "${RPC_CALL_LOG}" "fips-fail rpc skips nodes"
}

run_gate_box() {
  local path_val="$1" fault="$2"; shift 2
  rm -f -- "${GATE_CALL_LOG}" "${GATE_REPORT}" "${GATE_PV_REPORT}"
  run_with_env "${GATE_HOME}" "${path_val}" "${HOST_OPENSSL_PREFIX}" "GATE_BIN=${GATE_BIN}" "GATE_CALL_LOG=${GATE_CALL_LOG}" "GATE_FAULT=${fault}" "REPORT_PATH=${GATE_REPORT}" "PV_REPORT_PATH=${GATE_PV_REPORT}" "$@"
}

make_gate_box() {
  local box="${TMP_ROOT}/runtime-box" stub="${TMP_ROOT}/runtime-stub.sh" link
  GATE_BIN="${box}/bin"; GATE_HOME="${box}/home"; GATE_CALL_LOG="${TMP_ROOT}/runtime-calls.log"
  GATE_REPORT="${TMP_ROOT}/runtime-report.json"; GATE_PV_REPORT="${TMP_ROOT}/runtime-pv-report.json"
  GATE_SCRIPT="${box}/scripts/node-runtime-total-parity-gate.sh"
  mkdir -p "${box}/scripts" "${box}/clients/go" "${box}/clients/rust" "${GATE_HOME}" "${GATE_BIN}"
  cp "${REPO_ROOT}/scripts/node-runtime-total-parity-gate.sh" "${REPO_ROOT}/scripts/devnet-process-common.sh" "${box}/scripts/"; chmod +x "${GATE_SCRIPT}"
  cat >"${GATE_HOME}/.bash_profile" <<'EOF'
export PATH="${GATE_BIN}:${PATH}"
EOF
  cat >"${stub}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${0##*/}" in
  dev-env.sh)
    [[ -z "${LAUNCHER_LOG:-}" ]] || "${LAUNCHER_RECORDER}" "$@"
    mode="dual"
    if [[ "${1:-}" == "--go" ]]; then mode="go"; export RUBIN_GO_ONLY=1; unset RUBIN_P2P_INTEROP; shift; else unset RUBIN_GO_ONLY; fi
    [[ "${1:-}" == "--" ]] || exit 2; shift
    if [[ "${1:-}" == *fips-preflight.sh ]]; then printf 'FIPS_PREFLIGHT|%s\n' "${mode}" >>"${GATE_CALL_LOG}"; echo "OK: fips-preflight"; exit "${STUB_FIPS_RC:-0}"; fi
    if [[ "${RUBIN_OPENSSL_FIPS_MODE:-off}" == "only" && "${RUBIN_OPENSSL_SKIP_FIPS_GUARD:-0}" != "1" ]]; then echo "[dev-env] enforcing FIPS-only runtime guard via fips-preflight.sh"; fi
    printf 'DEVENV|%s|%s\n' "${mode}" "$1" >>"${GATE_CALL_LOG}"
    export PATH="${GATE_BIN}:${PATH}"
    exec "$@" ;;
  test_node_dry_run_parity.sh)
    printf 'DRY_RUN|%s\n' "${RUBIN_GO_ONLY:-}" >>"${GATE_CALL_LOG}"
    [[ "${RUBIN_GO_ONLY:-}" != "1" || "${GATE_FAULT:-}" == "empty_dry_run" ]] || printf 'PASS: Go --dry-run profile and zero-write hold on the 25 listed rows\n' ;;
  test_node_storage_lock_parity.sh)
    printf 'LOCK|%s|%s\n' "${1:-}" "${RUBIN_GO_ONLY:-}" >>"${GATE_CALL_LOG}"
    [[ "${GATE_FAULT:-}" != "fail_atomic" || "${1:-}" != "atomic-parent" ]] || exit 9
    [[ "${RUBIN_GO_ONLY:-}" != "1" ]] || printf 'PASS: go storage lock profile (%s)\n' "${1:-}" ;;
  devnet-rpc-parity-smoke.sh)
    printf 'RPC_SMOKE|%s\n' "${RUBIN_GO_ONLY:-}" >>"${GATE_CALL_LOG}"
    [[ "${RUBIN_GO_ONLY:-}" != "1" ]] || printf 'PASS: Go devnet RPC smoke matched tip 101:0000 and accepted tx via both Go nodes\n' ;;
  pv-soak-ci-gate.sh)
    printf 'PV_SOAK|%s\n' "$*" >>"${GATE_CALL_LOG}"
    [[ "${1:-}" != "--report" || -z "${2:-}" ]] || printf '{}\n' >"$2" ;;
  go)
    printf 'GO|%s|%s|%s\n' "${RUBIN_GO_ONLY:-}" "${RUBIN_P2P_INTEROP:-}" "$*" >>"${GATE_CALL_LOG}"
    case " $* " in
      *"TestAnnounceTx"*)
        case "${GATE_FAULT:-}" in
          skip_relay) printf '{"Action":"skip","Test":"TestAnnounceTx"}\n' ;;
          subtest_relay) printf '%s\n' '{"Action":"pass","Test":"TestAnnounceTx/sub"}' '{"Action":"pass","Test":"TestAnnounceTxMetadataError"}' ;;
          *) printf '%s\n' '{"Action":"pass","Test":"TestAnnounceTx"}' '{"Action":"pass","Test":"TestAnnounceTxMetadataError"}' ;;
        esac ;;
      *"TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool"*) printf '{"Action":"pass","Test":"TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool"}\n' ;;
      *"TestParallel|TestPV|TestShadow"*)
        case "${GATE_FAULT:-}" in
          no_tests_pv) printf '%s\n' '{"Action":"start","Package":"p"}' '{"Action":"output","Package":"p","Output":"testing: warning: no tests to run\n"}' '{"Action":"pass","Package":"p"}' ;;
          bad_json_pv) printf 'testing: warning: no tests to run\n' ;;
          *)
            for t in TestPV14_CollectValues_AllOK TestPV14_CollectValues_WithError TestPV14_DeterministicReplay_MultiTxBlock_Parity \
              TestPV14_FirstTxError_AllValid TestPV14_FirstTxError_Empty TestPV14_FirstTxError_FirstByIndex TestPV14_FirstTxError_SingleError \
              TestPV14_RunTxValidationWorkers_CancelledContext TestPV14_RunTxValidationWorkers_ValidP2PK TestPV14_RunTxValidationWorkers_WithSigCache \
              TestPV14_SigCache_HitMissTracking TestPV14_SigCheckQueue_AssertFlushedNonEmpty TestPV14_SigCheckQueue_FlushEmpty \
              TestPV14_SigCheckQueue_NilErrOnFail TestPV14_ValidateTxLocal_WitnessUnderflow TestPV14_WorkerPool_EmptyTasks TestPV14_WorkerPool_PanicRecovery; do
              [[ "${GATE_FAULT:-}" != "partial_pv" || "${t}" != "TestPV14_WorkerPool_PanicRecovery" ]] || continue
              printf '{"Action":"pass","Test":"%s"}\n' "${t}"
            done ;;
        esac ;;
    esac ;;
  cargo) printf 'CARGO|%s\n' "$*" >>"${GATE_CALL_LOG}" ;;
  git) if [[ "$*" == *"rev-parse HEAD"* ]]; then printf '0000000000000000000000000000000000000000\n'; else exit 1; fi ;;
  *) exit 2 ;;
esac
EOF
  chmod +x "${stub}"
  for link in "${box}/scripts/dev-env.sh" "${box}/scripts/test_node_dry_run_parity.sh" "${box}/scripts/test_node_storage_lock_parity.sh" \
    "${box}/scripts/devnet-rpc-parity-smoke.sh" "${box}/scripts/pv-soak-ci-gate.sh" "${GATE_BIN}/go" "${GATE_BIN}/cargo" "${GATE_BIN}/git"; do
    ln -sf "${stub}" "${link}"
  done
}
test_runtime_gate_modes_and_faults() {
  local box="${TMP_ROOT}/runtime-box" gate_script bash_bin bad log exp_go spec fault need
  make_gate_box; gate_script="${GATE_SCRIPT}"; bash_bin="$(type -P bash)"
  for bad in invalid 0; do
    rm -f -- "${GATE_CALL_LOG}" "${GATE_REPORT}" "${GATE_PV_REPORT}"
    run_in_env "PATH=" "RUBIN_GO_ONLY=${bad}" "REPORT_PATH=${GATE_REPORT}" "PV_REPORT_PATH=${GATE_PV_REPORT}" "GATE_CALL_LOG=${GATE_CALL_LOG}" "${bash_bin}" "${gate_script}"
    assert_eq "${LAST_RC}" "2" "invalid RUBIN_GO_ONLY=${bad} runtime exit status"; assert_eq "${LAST_OUT}" "" "invalid RUBIN_GO_ONLY=${bad} runtime stdout"
    assert_contains "${LAST_ERR}" "RUBIN_GO_ONLY" "invalid RUBIN_GO_ONLY=${bad} runtime stderr"; assert_file_absent "${GATE_CALL_LOG}" "invalid RUBIN_GO_ONLY=${bad} runtime skips stages"
    assert_file_absent "${GATE_REPORT}" "invalid RUBIN_GO_ONLY=${bad} runtime skips report"; assert_file_absent "${GATE_PV_REPORT}" "invalid RUBIN_GO_ONLY=${bad} runtime skips pv report"
  done
  run_gate_box "${COLD_PATH}" "" "RUBIN_P2P_INTEROP=1" "${DEV_ENV}" --go -- bash "${gate_script}"
  assert_eq "${LAST_RC}" "0" "go-mode runtime exit status"; assert_contains "${LAST_OUT}" "[node-runtime-go-profile] PASS" "go-mode runtime pass banner"
  assert_not_contains "${LAST_OUT}" "parity" "go-mode runtime omits parity"; assert_not_contains "${LAST_OUT}" "Rust" "go-mode runtime omits Rust"; assert_not_contains "${LAST_OUT}" "cargo" "go-mode runtime omits cargo"
  assert_file_absent "${GATE_REPORT}" "go-mode runtime skips report"; assert_file_absent "${GATE_PV_REPORT}" "go-mode runtime skips pv report"
  log="$(cat "${GATE_CALL_LOG}")"
  assert_contains "${log}" "DRY_RUN|1" "go-mode runtime runs dry-run"; assert_contains "${log}" "LOCK|datadir|1" "go-mode runtime runs datadir lock"
  assert_contains "${log}" "LOCK|atomic-parent|1" "go-mode runtime runs atomic-parent lock"; assert_contains "${log}" "RPC_SMOKE|1" "go-mode runtime runs rpc smoke"
  assert_contains "${log}" "GO|1||-C ${box}/clients/go test -json ./node/p2p -run ^(TestAnnounceTx|TestAnnounceTxMetadataError)\$ -count=1" "go-mode runtime runs relay test"
  assert_contains "${log}" "GO|1||-C ${box}/clients/go test -json ./node -run ^TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool\$ -count=1" "go-mode runtime runs reorg test"
  assert_contains "${log}" "GO|1||-C ${box}/clients/go test -json ./consensus/ -run TestParallel|TestPV|TestShadow -count=1 -timeout=120s" "go-mode runtime runs pv test"
  assert_contains "${LAST_OUT}" '"Test":"TestAnnounceTx"' "go-mode runtime propagates relay completion"; assert_contains "${LAST_OUT}" '"Test":"TestPV14_CollectValues_AllOK"' "go-mode runtime propagates pv completion"
  assert_not_contains "${log}" "TestRustInterop" "go-mode runtime omits rust interop"; assert_not_contains "${log}" "CARGO|" "go-mode runtime omits cargo"; assert_not_contains "${log}" "PV_SOAK|" "go-mode runtime omits pv soak"
  exp_go="$(printf '%s\n' "DEVENV|go|bash" "DRY_RUN|1" "DEVENV|go|bash" "LOCK|datadir|1" "DEVENV|go|bash" "LOCK|atomic-parent|1" "DEVENV|go|${box}/scripts/devnet-rpc-parity-smoke.sh" "RPC_SMOKE|1" "DEVENV|go|go" "GO|1||-C ${box}/clients/go test -json ./node/p2p -run ^(TestAnnounceTx|TestAnnounceTxMetadataError)\$ -count=1" "DEVENV|go|go" "GO|1||-C ${box}/clients/go test -json ./node -run ^TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool\$ -count=1" "DEVENV|go|go" "GO|1||-C ${box}/clients/go test -json ./consensus/ -run TestParallel|TestPV|TestShadow -count=1 -timeout=120s")"
  assert_eq "${log}" "${exp_go}" "go-mode runtime exact stage sequence"
  run_gate_box "${COLD_PATH}" "fail_atomic" "${DEV_ENV}" --go -- bash "${gate_script}"
  assert_eq "${LAST_RC}" "9" "atomic-parent fault exit status"; assert_not_contains "${LAST_OUT}" "[node-runtime-go-profile] PASS" "atomic-parent fault omits pass banner"
  assert_not_contains "$(cat "${GATE_CALL_LOG}")" "RPC_SMOKE|" "atomic-parent fault stops before rpc smoke"; assert_file_absent "${GATE_REPORT}" "atomic-parent fault skips report"; assert_file_absent "${GATE_PV_REPORT}" "atomic-parent fault skips pv report"
  for spec in "empty_dry_run|missing required banner: PASS: Go --dry-run profile" "skip_relay|action=skip" "subtest_relay|missing required passing Go tests: TestAnnounceTx" \
    "no_tests_pv|missing required passing Go tests:" "bad_json_pv|invalid go test -json line 1" "partial_pv|missing required passing Go tests: TestPV14_WorkerPool_PanicRecovery"; do
    fault="${spec%%|*}"; need="${spec#*|}"; run_gate_box "${COLD_PATH}" "${fault}" "${DEV_ENV}" --go -- bash "${gate_script}"
    assert_eq "${LAST_RC}" "1" "runtime fault ${fault} exit status"; assert_contains "${LAST_ERR}" "${need}" "runtime fault ${fault} stderr"
    assert_not_contains "${LAST_ERR}" "Traceback" "runtime fault ${fault} omits traceback"; assert_not_contains "${LAST_OUT}" "[node-runtime-go-profile] PASS" "runtime fault ${fault} omits pass banner"
    assert_file_absent "${GATE_REPORT}" "runtime fault ${fault} skips report"; assert_file_absent "${GATE_PV_REPORT}" "runtime fault ${fault} skips pv report"
    [[ "${fault}" != "empty_dry_run" ]] || assert_not_contains "$(cat "${GATE_CALL_LOG}")" "LOCK|" "empty_dry_run stops before storage lock"
    [[ "${fault}" != "skip_relay" && "${fault}" != "subtest_relay" ]] || assert_not_contains "$(cat "${GATE_CALL_LOG}")" "TestApplyBlockWithReorg" "${fault} stops before reorg"
  done
  run_gate_box "${COLD_PATH}" "" "RUBIN_GO_ONLY=1" "RUBIN_OPENSSL_FIPS_MODE=only" "${bash_bin}" "${gate_script}"
  assert_eq "${LAST_RC}" "0" "fips-only runtime exit status"; assert_contains "${LAST_OUT}" "[node-runtime-go-profile] PASS" "fips-only runtime pass banner"; assert_contains "${LAST_OUT}" '"Test":"TestPV14_CollectValues_AllOK"' "fips-only runtime propagates pv json"; assert_contains "${LAST_ERR}" "OK: fips-preflight" "fips-only runtime preflight stderr"; assert_not_contains "${LAST_OUT}" "OK: fips-preflight" "fips-only runtime preflight omits stdout"
  log="$(cat "${GATE_CALL_LOG}")"; assert_contains "${log}" "FIPS_PREFLIGHT|go" "fips-only runtime logs preflight"; assert_contains "${log}" "GO|1||-C ${box}/clients/go test -json ./consensus/" "fips-only runtime runs pv"; assert_file_absent "${GATE_REPORT}" "fips-only runtime skips report"; assert_file_absent "${GATE_PV_REPORT}" "fips-only runtime skips pv report"
  run_gate_box "${COLD_PATH}" "" "RUBIN_GO_ONLY=1" "RUBIN_OPENSSL_FIPS_MODE=only" "STUB_FIPS_RC=19" "${bash_bin}" "${gate_script}"
  assert_eq "${LAST_RC}" "19" "fips-fail runtime exit status"; log="$(cat "${GATE_CALL_LOG}")"; assert_contains "${log}" "FIPS_PREFLIGHT|go" "fips-fail runtime logs preflight"; assert_not_contains "${log}" "GO|1||-C " "fips-fail runtime stops before go test"; assert_not_contains "${LAST_OUT}" "[node-runtime-go-profile] PASS" "fips-fail runtime omits pass banner"; assert_file_absent "${GATE_REPORT}" "fips-fail runtime skips report"; assert_file_absent "${GATE_PV_REPORT}" "fips-fail runtime skips pv report"
  run_gate_box "${GATE_BIN}:${COLD_PATH}" "" "${bash_bin}" "${gate_script}"
  assert_eq "${LAST_RC}" "0" "dual-mode unset runtime exit status"; assert_contains "${LAST_OUT}" "[node-runtime-total-parity] PASS" "dual-mode unset runtime pass banner"
  log="$(cat "${GATE_CALL_LOG}")"
  assert_contains "${log}" "TestRustInterop" "dual-mode unset runtime runs rust interop"; assert_contains "${log}" "CARGO|" "dual-mode unset runtime runs cargo"; assert_contains "${log}" "PV_SOAK|" "dual-mode unset runtime runs pv soak"
  python3 - "${GATE_REPORT}" <<'PY' || fail "dual-mode runtime report JSON check failed"
import json, pathlib, sys
try:
    data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, UnicodeError, ValueError) as exc:
    raise SystemExit(f"invalid report json: {exc}")
if data.get("gate") != "node-runtime-total-parity" or data.get("verdict") != "PASS" or data.get("head_sha") != "0" * 40 or len(data.get("stages", [])) != 8:
    raise SystemExit(f"unexpected report payload: {data}")
PY
  run_gate_box "${GATE_BIN}:${COLD_PATH}" "" "RUBIN_GO_ONLY=" "${bash_bin}" "${gate_script}"
  assert_eq "${LAST_RC}" "0" "dual-mode empty runtime exit status"; assert_contains "${LAST_OUT}" "[node-runtime-total-parity] PASS" "dual-mode empty runtime pass banner"; assert_contains "$(cat "${GATE_CALL_LOG}")" "CARGO|" "dual-mode empty runtime runs cargo"
}

# Build boxes for the compact relay, compact+DA and two-node launchers. The wrapper, git, lsof and
# child soaks are stubs. The relay copy omits the node and proxy steps between its build and its Go test.
make_launcher_boxes() {
  local name source
  LAUNCHER_BOX="${TMP_ROOT}/launcher-box"; LAUNCHER_TMP="${TMP_ROOT}/launcher-tmp"
  LAUNCHER_LOG="${TMP_ROOT}/launcher-requests.log"; LAUNCHER_PATHS="${TMP_ROOT}/launcher-openssl-paths.log"
  LAUNCHER_RECORDER="${LAUNCHER_BOX}/record-request.sh"
  mkdir -p "${LAUNCHER_BOX}/bin" "${LAUNCHER_BOX}/spec" "${LAUNCHER_BOX}/lib64-prefix/ssl" "${LAUNCHER_BOX}/lib64-prefix/lib64/ossl-modules"
  : >"${LAUNCHER_BOX}/lib64-prefix/ssl/openssl-fips.cnf"
  : >"${LAUNCHER_BOX}/spec/RUBIN_COMPACT_BLOCKS.md"; : >"${LAUNCHER_BOX}/spec/RUBIN_L1_P2P_AUX.md"
  # Log "<request>|<mode>|<skip>" and the OpenSSL paths as received. Exit 7 at the LAUNCHER_STOP request.
  cat >"${LAUNCHER_RECORDER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" != "--go" ]] || shift
[[ "${1:-}" != "--" ]] || shift
request="${1##*/}"; [[ "${request}" != "go" ]] || request="go ${4:-}"
printf '%s|%s|%s\n' "${request}" "${RUBIN_OPENSSL_FIPS_MODE-unset}" "${RUBIN_OPENSSL_SKIP_FIPS_GUARD-unset}" >>"${LAUNCHER_LOG}"
printf 'OPENSSL_CONF=%s\nOPENSSL_MODULES=%s\n' "${OPENSSL_CONF-unset}" "${OPENSSL_MODULES-unset}" >"${LAUNCHER_PATHS}"
[[ "${request}" != "${LAUNCHER_STOP:-}" ]] || exit 7
EOF
  cat >"${LAUNCHER_BOX}/dev-env.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
"${LAUNCHER_RECORDER}" "$@"
[[ "${2:-}" != *fips-preflight.sh ]] || { echo "OK: fips-preflight"; exit "${STUB_FIPS_RC:-0}"; }
EOF
  cat >"${LAUNCHER_BOX}/child-soak.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
"${LAUNCHER_RECORDER}" "$0"
report="${RUBIN_PROCESS_ARTIFACT_PARENT}/${0##*/}.json"
printf '{"participants":[{"pid":%s,"binary":"child-soak"}]}\n' "$$" >"${report}"
printf 'PASS: report=%s\n' "${report}"
EOF
  cat >"${LAUNCHER_BOX}/bin/git" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"rev-parse HEAD") echo "0000000000000000000000000000000000000000" ;;
  *"remote get-url origin") echo "https://github.com/2tbmz9y2xt-lang/rubin-spec" ;;
esac
EOF
  printf '#!/usr/bin/env bash\nexit 1\n' >"${LAUNCHER_BOX}/bin/lsof"
  chmod +x "${LAUNCHER_RECORDER}" "${LAUNCHER_BOX}/dev-env.sh" "${LAUNCHER_BOX}/child-soak.sh" "${LAUNCHER_BOX}/bin/git" "${LAUNCHER_BOX}/bin/lsof"
  for name in relay soak two-node; do
    case "${name}" in relay) source="devnet-go-compact-relay.sh" ;; soak) source="devnet-go-compact-da-soak.sh" ;; *) source="devnet-go-two-node-full-block.sh" ;; esac
    mkdir -p "${LAUNCHER_BOX}/${name}/scripts"
    cp "${REPO_ROOT}/scripts/devnet-process-common.sh" "${LAUNCHER_BOX}/dev-env.sh" "${LAUNCHER_BOX}/${name}/scripts/"
    cp "${REPO_ROOT}/scripts/${source}" "${LAUNCHER_BOX}/${name}/scripts/launcher.sh"
  done
  sed '/^write_proxy$/,/^wait_sendcmpct_exchange$/d' "${REPO_ROOT}/scripts/devnet-go-compact-relay.sh" >"${LAUNCHER_BOX}/relay/scripts/launcher.sh"
  cp "${LAUNCHER_BOX}/child-soak.sh" "${LAUNCHER_BOX}/soak/scripts/devnet-go-compact-relay.sh"
  cp "${LAUNCHER_BOX}/child-soak.sh" "${LAUNCHER_BOX}/soak/scripts/devnet-go-da-relay.sh"
}

# Run one launcher with the given environment and an empty TMPDIR. The RPC smoke stops at its mining step.
run_launcher() {
  local name="$1"; shift
  rm -rf -- "${LAUNCHER_TMP}"; mkdir -p "${LAUNCHER_TMP}"; : >"${LAUNCHER_LOG}"; : >"${LAUNCHER_PATHS}"
  set -- "TMPDIR=${LAUNCHER_TMP}" "LAUNCHER_LOG=${LAUNCHER_LOG}" "LAUNCHER_PATHS=${LAUNCHER_PATHS}" "LAUNCHER_RECORDER=${LAUNCHER_RECORDER}" "LAUNCHER_STOP=mine" "$@"
  case "${name}" in
    rpc) run_rpc_box "" "$@" "RUBIN_GO_ONLY=1" "${RPC_SCRIPT}" ;;
    runtime) run_gate_box "${COLD_PATH}" "" "$@" "RUBIN_GO_ONLY=1" "$(type -P bash)" "${GATE_SCRIPT}" ;;
    *) run_with_env "${COLD_HOME}" "${LAUNCHER_BOX}/bin:${COLD_PATH}" "" "RUBIN_SPEC_ROOT=${LAUNCHER_BOX}/spec" "$@" "${LAUNCHER_BOX}/${name}/scripts/launcher.sh" ;;
  esac
}
check_first_request() {
  local label="$1" name="$2" request="$3" mode="$4"; shift 4
  run_launcher "${name}" "LAUNCHER_STOP=${request}" "$@"
  check assert_eq "$(cat "${LAUNCHER_LOG}")" "${request}|${mode}|unset" "${label} first request"
}
check_launcher_refusal() {
  local label="$1" name="$2"; shift 2
  run_launcher "${name}" "$@"
  check assert_eq "$(cat "${LAUNCHER_LOG}")" "" "${label} requests"
  check assert_eq "${LAST_RC}" "1" "${label} exit status"
  check assert_eq "${LAST_ERR}" "ERROR: invalid RUBIN_OPENSSL_FIPS_MODE" "${label} stderr"
  check assert_eq "$(find "${LAUNCHER_TMP}" -mindepth 1)" "" "${label} temporary files"
}
check_launcher_mode_normalization() {
  local spec name
  check_first_request "rpc padded OnLy" rpc "go build" only "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}"
  check_first_request "rpc unset mode" rpc "go build" off
  check_first_request "rpc empty mode" rpc "go build" off "RUBIN_OPENSSL_FIPS_MODE="
  check_first_request "rpc whitespace mode" rpc "go build" off "RUBIN_OPENSSL_FIPS_MODE=${UNICODE_SPACE}"
  for spec in "off|off" "OfF|off" "ready|ready" "rEaDy|ready" "only|only" "ONLY|only"; do
    check_first_request "rpc ${spec%|*}" rpc "go build" "${spec#*|}" "RUBIN_OPENSSL_FIPS_MODE=${spec%|*}"
  done
  check_launcher_refusal "rpc strict with skipped guard" rpc "RUBIN_OPENSSL_FIPS_MODE=strict" "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1"
  check_launcher_refusal "rpc on ly" rpc "RUBIN_OPENSSL_FIPS_MODE=on ly"
  for spec in "relay|go build" "soak|devnet-go-compact-relay.sh" "runtime|bash" "two-node|go build"; do
    name="${spec%%|*}"
    check_first_request "${name} padded OnLy" "${name}" "${spec#*|}" only "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}"
    check_first_request "${name} unset mode" "${name}" "${spec#*|}" off
    check_launcher_refusal "${name} strict with skipped guard" "${name}" "RUBIN_OPENSSL_FIPS_MODE=strict" "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1"
  done
}

check_failed_preflight() {
  local name="$1" protected="$2" verdict="$3" requests
  run_launcher "${name}" "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}" "STUB_FIPS_RC=19"
  requests="$(cat "${LAUNCHER_LOG}")"
  check assert_contains "${requests}" $'\nfips-preflight.sh|only|unset' "${name} failed preflight request"
  check assert_not_contains "${requests}" "${protected}|" "${name} ${protected} after failed preflight"
  check assert_eq "${LAST_RC}" "19" "${name} failed preflight exit status"
  check assert_not_contains "${LAST_OUT}" "${verdict}" "${name} failed preflight stdout"
  check assert_contains "${LAST_ERR}" "OK: fips-preflight" "${name} failed preflight stderr"
}
check_skipped_preflight() {
  local name="$1" requests
  run_launcher "${name}" "LAUNCHER_STOP=go test" "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}" "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1"
  requests="$(cat "${LAUNCHER_LOG}")"
  check assert_not_contains "${requests}" "fips-preflight.sh|" "${name} skip=1 preflight request"
  check assert_contains "${requests}" $'\ngo test|only|1' "${name} skip=1 captured request"
}
# The mining step runs only after the launcher parsed the captured key material as JSON.
check_rpc_capture() {
  local label="$1" mode="$2" skip="$3" preflights="$4" expected; shift 4
  expected="go build|${mode}|${skip}"$'\n'"go build|${mode}|${skip}"
  [[ "${preflights}" == "0" ]] || expected+=$'\n'"fips-preflight.sh|${mode}|${skip}"
  expected+=$'\n'"go run|${mode}|1"$'\n'"mine|${mode}|${skip}"
  [[ "${skip}" == "unset" ]] || set -- "RUBIN_OPENSSL_SKIP_FIPS_GUARD=${skip}" "$@"
  run_launcher rpc "$@"
  check assert_eq "$(cat "${LAUNCHER_LOG}")" "${expected}" "${label} requests"
  check assert_eq "$(count_text "${LAST_ERR}" "OK: fips-preflight")" "${preflights}" "${label} preflight stderr"
  check assert_not_contains "${LAST_OUT}" "OK: fips-preflight" "${label} preflight stdout"
}
check_launcher_preflight_order() {
  local mode name
  check_failed_preflight rpc "go run" "PASS: Go devnet RPC smoke"
  check_failed_preflight relay "go test" "PASS: Go compact relay"
  check_failed_preflight soak "go test" "PASS: Go compact+DA"
  check_failed_preflight runtime "go test" "[node-runtime-go-profile] PASS"
  for name in relay soak runtime; do check_skipped_preflight "${name}"; done
  for mode in "${PADDED_ONLY}" only; do
    check_rpc_capture "rpc mode '${mode}'" only unset 1 "RUBIN_OPENSSL_FIPS_MODE=${mode}"
    check_rpc_capture "rpc mode '${mode}' skip=1" only 1 0 "RUBIN_OPENSSL_FIPS_MODE=${mode}"
  done
  check_rpc_capture "rpc only skip=true" only true 1 "RUBIN_OPENSSL_FIPS_MODE=only"
  check_rpc_capture "rpc off" off unset 0 "RUBIN_OPENSSL_FIPS_MODE=off"
  check_rpc_capture "rpc ready" ready unset 0 "RUBIN_OPENSSL_FIPS_MODE=ready"
}

check_two_node_paths() {
  local label="$1" conf="$2" modules="$3"; shift 3
  run_launcher two-node "LAUNCHER_STOP=go build" "$@"
  check assert_eq "$(sed -n 1p "${LAUNCHER_PATHS}")" "OPENSSL_CONF=${conf}" "${label} first build config"
  check assert_eq "$(sed -n 2p "${LAUNCHER_PATHS}")" "OPENSSL_MODULES=${modules}" "${label} first build modules"
}
check_two_node_openssl_defaults() {
  local conf="${HOST_OPENSSL_PREFIX}/ssl/openssl-fips.cnf" modules="${HOST_OPENSSL_PREFIX}/lib64/ossl-modules" lib64="${LAUNCHER_BOX}/lib64-prefix"
  [[ ! -d "${HOST_OPENSSL_PREFIX}/lib/ossl-modules" ]] || modules="${HOST_OPENSSL_PREFIX}/lib/ossl-modules"
  check_two_node_paths "two-node padded OnLy skip=1" "${conf}" "${modules}" "OPENSSL_DIR=${HOST_OPENSSL_PREFIX}" "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}" "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1"
  check_two_node_paths "two-node padded OnLy" "${conf}" "${modules}" "OPENSSL_DIR=${HOST_OPENSSL_PREFIX}" "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}"
  check_two_node_paths "two-node only" "${conf}" "${modules}" "OPENSSL_DIR=${HOST_OPENSSL_PREFIX}" "RUBIN_OPENSSL_FIPS_MODE=only"
  check_two_node_paths "two-node lib64" "${lib64}/ssl/openssl-fips.cnf" "${lib64}/lib64/ossl-modules" "OPENSSL_DIR=${lib64}" "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}"
  check_two_node_paths "two-node explicit paths" "/explicit/cnf" "/explicit/modules" "OPENSSL_DIR=${HOST_OPENSSL_PREFIX}" "RUBIN_OPENSSL_FIPS_MODE=${PADDED_ONLY}" "RUBIN_OPENSSL_CONF=/explicit/cnf" "RUBIN_OPENSSL_MODULES=/explicit/modules"
}

# Build the box for the binary soak launcher. The wrapper prints a guard line at key generation, then runs or
# refuses the child. The built node records its mining request and exits 7. python3 records reads of the key file.
make_binary_soak_box() {
  local box="${LAUNCHER_BOX}/binary-soak"
  SOAK_BIN_DIR="${box}/bin"; SOAK_PAYLOAD="${box}/payload.json"; SOAK_GUARD_LINE="guard diagnostics, not JSON"; SOAK_KEYGEN_LINE="generator diagnostics, not JSON"
  SOAK_FROM="f0f1f2f3f0f1f2f3f0f1f2f3f0f1f2f3"; SOAK_MINE="a0a1a2a3a0a1a2a3a0a1a2a3a0a1a2a3"; SOAK_TO="c0c1c2c3c0c1c2c3c0c1c2c3c0c1c2c3"
  mkdir -p "${box}/scripts" "${SOAK_BIN_DIR}"
  cp "${REPO_ROOT}/scripts/devnet-process-common.sh" "${box}/scripts/"; cp "${REPO_ROOT}/scripts/devnet-go-binary-soak.sh" "${box}/scripts/launcher.sh"
  printf '{"from_der_hex":"%s","mine_address_hex":"%s","to_address_hex":"%s"}\n' "${SOAK_FROM}" "${SOAK_MINE}" "${SOAK_TO}" >"${SOAK_PAYLOAD}"
  cat >"${box}/scripts/dev-env.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "--" ]] || exit 2; shift
if [[ "$*" == *"/keygen.go"* && "${RUBIN_OPENSSL_FIPS_MODE:-off}" == "only" && "${RUBIN_OPENSSL_SKIP_FIPS_GUARD:-0}" != "1" ]]; then
  "${LAUNCHER_RECORDER}" guard; printf '%s\n' "${SOAK_GUARD_LINE}"
  [[ "${SOAK_GUARD_RC}" == "0" ]] || exit "${SOAK_GUARD_RC}"
fi
exec "$@"
EOF
  cat >"${SOAK_BIN_DIR}/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
"${LAUNCHER_RECORDER}" go "$@"
case "$*" in
  "-C "*"/clients/go build -o "*" ./cmd/rubin-"*) cp "${0%/*}/built-node" "$5" ;;
  "-C "*"/clients/go run "*"/keygen.go") [[ -s "$4" ]] || exit 2; printf '%s\n' "${SOAK_KEYGEN_LINE}" >&2; cat "${SOAK_PAYLOAD}"; exit "${SOAK_KEYGEN_RC}" ;;
  *) exit 2 ;;
esac
EOF
  cat >"${SOAK_BIN_DIR}/built-node" <<'EOF'
#!/usr/bin/env bash
"${LAUNCHER_RECORDER}" "mine ${4:-} ${5:-}"
exit 7
EOF
  cat >"${SOAK_BIN_DIR}/python3" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" != *"/keygen.json"* ]] || "${LAUNCHER_RECORDER}" read
exec "${SOAK_REAL_PY3}" "$@"
EOF
  chmod +x "${box}/scripts/dev-env.sh" "${box}/scripts/launcher.sh" "${SOAK_BIN_DIR}/go" "${SOAK_BIN_DIR}/built-node" "${SOAK_BIN_DIR}/python3"
}
run_binary_soak() {
  local guard_rc="$1" keygen_rc="$2"; shift 2
  run_launcher binary-soak "PATH=${SOAK_BIN_DIR}:${LAUNCHER_BOX}/bin:${COLD_PATH}" "RUBIN_OPENSSL_FIPS_MODE=only" "SOAK_GUARD_RC=${guard_rc}" "SOAK_KEYGEN_RC=${keygen_rc}" \
    "SOAK_GUARD_LINE=${SOAK_GUARD_LINE}" "SOAK_KEYGEN_LINE=${SOAK_KEYGEN_LINE}" "SOAK_PAYLOAD=${SOAK_PAYLOAD}" "SOAK_REAL_PY3=$(type -P python3)" "$@"
}
assert_same_bytes() { cmp -s "$1" "$2" || fail "$3: '$1' differs from '$2'"; }
# After a run of the generator its diagnostics are on stderr and the payload values are on neither console stream.
check_binary_soak_streams() {
  local label="$1" value
  check assert_contains "${LAST_ERR}" "${SOAK_KEYGEN_LINE}" "${label} generator stderr"
  for value in "${SOAK_FROM}" "${SOAK_MINE}" "${SOAK_TO}"; do
    check assert_not_contains "${LAST_OUT}" "${value}" "${label} key material on stdout"
    check assert_not_contains "${LAST_ERR}" "${value}" "${label} key material on stderr"
  done
}
check_binary_soak_keygen() {
  local builds=$'go build|only|unset\ngo build|only|unset\nguard|only|unset' reads=$'read|only|unset\nread|only|unset\nread|only|unset'
  local -a captured
  make_binary_soak_box
  run_binary_soak 0 0
  captured=("${LAUNCHER_TMP}"/go-binary-soak.*/keygen.json)
  check assert_same_bytes "${captured[0]}" "${SOAK_PAYLOAD}" "binary soak captured key file"
  check assert_eq "$(cat "${LAUNCHER_LOG}")" "${builds}"$'\ngo run|only|unset\n'"${reads}"$'\n'"mine --mine-address ${SOAK_MINE}|only|unset" "binary soak requests"
  check assert_eq "${LAST_RC}" "7" "binary soak exit status at mining"
  check assert_contains "${LAST_ERR}" "${SOAK_GUARD_LINE}" "binary soak guard stderr"
  check assert_not_contains "${LAST_OUT}" "${SOAK_GUARD_LINE}" "binary soak guard stdout"
  check_binary_soak_streams "binary soak"
  run_binary_soak 0 0 "RUBIN_OPENSSL_SKIP_FIPS_GUARD=1"
  check assert_eq "$(cat "${LAUNCHER_LOG}")" $'go build|only|1\ngo build|only|1\ngo run|only|1\nread|only|1\nread|only|1\nread|only|1\n'"mine --mine-address ${SOAK_MINE}|only|1" "binary soak skip=1 requests"
  check_binary_soak_streams "binary soak skip=1"
  run_binary_soak 1 0
  check assert_eq "$(cat "${LAUNCHER_LOG}")" "${builds}" "binary soak refused guard requests"
  check assert_eq "${LAST_RC}" "1" "binary soak refused guard exit status"
  check assert_contains "${LAST_ERR}" "${SOAK_GUARD_LINE}" "binary soak refused guard stderr"
  run_binary_soak 0 9
  check assert_eq "$(cat "${LAUNCHER_LOG}")" "${builds}"$'\ngo run|only|unset' "binary soak failed generator requests"
  check assert_eq "${LAST_RC}" "9" "binary soak failed generator exit status"
  check_binary_soak_streams "binary soak failed generator"
}

test_launcher_fips_modes() {
  local FIPS_MISMATCHES=0 PADDED_ONLY=$'\xC2\xA0\xC2\xA0  OnLy\t  \xC2\xA0\xC2\xA0'
  make_rpc_box; make_gate_box; make_launcher_boxes
  check_launcher_mode_normalization
  check_launcher_preflight_order
  check_two_node_openssl_defaults
  check_binary_soak_keygen
  (( FIPS_MISMATCHES == 0 )) || fail "launcher FIPS mode mismatches: ${FIPS_MISMATCHES}"
}

COLD_PATH="$(build_cold_path)"
[[ -n "${COLD_PATH}" ]] || fail "filtered cold PATH is empty"
if (PATH="${COLD_PATH}"; hash -r; command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1); then
  fail "filtered cold PATH unexpectedly contains cargo or rustc"
fi
HOST_OPENSSL_PREFIX="$(resolve_openssl_prefix)"

if [[ "${1:-}" == "--fips-mode" ]]; then
  test_fips_mode_spellings
  test_fips_only_guard_blocks_then_dispatches_and_bypasses_self
  echo "OK: go_ci_env_test --fips-mode passed"
  exit 0
fi
if [[ "${1:-}" == "--launcher-fips" ]]; then
  test_launcher_fips_modes
  echo "OK: go_ci_env_test --launcher-fips passed"
  exit 0
fi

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
test_fips_mode_spellings
test_fips_only_guard_blocks_then_dispatches_and_bypasses_self
if host_has_rust; then
  test_dual_host_legacy_controls
else
  test_cold_host_legacy_refusal
fi
test_security_precheck_modes_and_refusals
test_dry_run_parity_modes_and_faults
test_storage_lock_parity_modes_and_faults
test_rpc_smoke_modes_and_faults
test_runtime_gate_modes_and_faults
test_launcher_fips_modes

echo "OK: go_ci_env_test passed"
