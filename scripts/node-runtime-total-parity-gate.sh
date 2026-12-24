#!/usr/bin/env bash
set -euo pipefail

case "${RUBIN_GO_ONLY:-}" in
  "") RUBIN_GO_ONLY_MODE=0; GATE_TAG="node-runtime-total-parity" ;;
  1) RUBIN_GO_ONLY_MODE=1; GATE_TAG="node-runtime-go-profile" ;;
  *) printf 'ERROR: invalid RUBIN_GO_ONLY value: %s\n' "${RUBIN_GO_ONLY}" >&2; exit 2 ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEV_ENV="${REPO_ROOT}/scripts/dev-env.sh"
GO_MODULE_ROOT="${REPO_ROOT}/clients/go"
RUST_MODULE_ROOT="${REPO_ROOT}/clients/rust"
REPORT_PATH="${REPORT_PATH:-/tmp/node-runtime-total-parity-report.json}"
PV_REPORT_PATH="${PV_REPORT_PATH:-/tmp/pv-soak-total-parity-report.json}"

run_stage() {
  local label="$1"
  shift
  echo "[${GATE_TAG}] ${label}"
  "$@"
}

# shellcheck disable=SC2329
cleanup_go_gate() {
  local status=$? cleanup_status=0
  if [[ -n "${GATE_TMP:-}" && -d "${GATE_TMP}" && ! -L "${GATE_TMP}" ]]; then
    rm -rf -- "${GATE_TMP}" || cleanup_status=$?
  fi
  (( status == 0 )) || exit "${status}"
  exit "${cleanup_status}"
}
if (( RUBIN_GO_ONLY_MODE == 1 )); then
  # Source the helper in a subshell, so that its setup does not reach this script.
  # shellcheck source=scripts/devnet-process-common.sh disable=SC1091
  RUBIN_OPENSSL_FIPS_MODE="$(source "${REPO_ROOT}/scripts/devnet-process-common.sh" && rubin_normalize_fips_mode "${RUBIN_OPENSSL_FIPS_MODE:-}")" || exit 1
  export RUBIN_OPENSSL_FIPS_MODE
  GATE_TMP_BASE="${TMPDIR:-/tmp}"
  GATE_TMP="$(mktemp -d "${GATE_TMP_BASE%/}/rubin-node-go-gate.XXXXXX")"
  trap cleanup_go_gate EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  run_go_driver_stage() {
    local label="$1" required_banner="$2" out="${GATE_TMP}/stage.out" rc=0
    shift 2
    echo "[${GATE_TAG}] ${label}"
    : >"${out}"
    "$@" >"${out}" || rc=$?
    cat "${out}"
    (( rc == 0 )) || return "${rc}"
    if [[ ! -s "${out}" ]] || ! grep -F -q -- "${required_banner}" "${out}"; then
      printf '[%s] FAIL: %s missing required banner: %s\n' "${GATE_TAG}" "${label}" "${required_banner}" >&2
      return 1
    fi
  }

  run_go_json_test() {
    local required_csv="$1" json_out="${GATE_TMP}/json.out" rc=0
    shift
    : >"${json_out}"
    if [[ "${RUBIN_OPENSSL_FIPS_MODE:-off}" == "only" && "${RUBIN_OPENSSL_SKIP_FIPS_GUARD:-0}" != "1" ]]; then
      "${DEV_ENV}" --go -- "${REPO_ROOT}/scripts/crypto/openssl/fips-preflight.sh" >&2 || return $?
    fi
    RUBIN_OPENSSL_SKIP_FIPS_GUARD=1 "$@" >"${json_out}" || rc=$?
    cat "${json_out}"
    (( rc == 0 )) || return "${rc}"
    python3 - "${json_out}" "${required_csv}" <<'PY'
import json
import pathlib
import sys

json_path, required_csv = pathlib.Path(sys.argv[1]), sys.argv[2]
required = [name for name in required_csv.split(",") if name]
if not required:
    raise SystemExit("empty required test list")
try:
    lines = json_path.read_text(encoding="utf-8").splitlines()
except (OSError, UnicodeError) as exc:
    raise SystemExit(f"cannot read go test -json output: {exc}")
passed = set()
non_empty = 0
for line_no, raw in enumerate(lines, 1):
    line = raw.strip()
    if not line:
        continue
    non_empty += 1
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SystemExit(f"invalid go test -json line {line_no}: {exc}")
    if not isinstance(event, dict):
        raise SystemExit(f"go test -json line {line_no} is not a JSON object")
    action = event.get("Action")
    test_name = event.get("Test")
    if action in ("skip", "fail"):
        raise SystemExit(f"go test -json reported action={action} for test={test_name!r}")
    if action == "pass" and isinstance(test_name, str) and test_name and "/" not in test_name:
        passed.add(test_name)
if non_empty == 0:
    raise SystemExit("empty go test -json output")
missing = [name for name in required if name not in passed]
if missing:
    raise SystemExit(f"missing required passing Go tests: {', '.join(missing)}")
PY
  }

  run_go_driver_stage "Stage 1/6: dry-run profile" "PASS: Go --dry-run profile" \
    "${DEV_ENV}" --go -- bash "${REPO_ROOT}/scripts/test_node_dry_run_parity.sh"
  run_go_driver_stage "Stage 2/6: storage writer-lock profile" "PASS: go storage lock profile (datadir)" \
    "${DEV_ENV}" --go -- bash "${REPO_ROOT}/scripts/test_node_storage_lock_parity.sh" datadir
  run_go_driver_stage "Stage 3/6: atomic parent writer-lock profile" "PASS: go storage lock profile (atomic-parent)" \
    "${DEV_ENV}" --go -- bash "${REPO_ROOT}/scripts/test_node_storage_lock_parity.sh" atomic-parent
  run_go_driver_stage "Stage 4/6: live Go devnet RPC smoke" "PASS: Go devnet RPC smoke matched tip" \
    "${DEV_ENV}" --go -- "${REPO_ROOT}/scripts/devnet-rpc-parity-smoke.sh"
  echo "[${GATE_TAG}] Stage 5/6: Go relay + txpool lifecycle checks"
  run_go_json_test "TestAnnounceTx,TestAnnounceTxMetadataError" \
    "${DEV_ENV}" --go -- go -C "${GO_MODULE_ROOT}" test -json ./node/p2p -run '^(TestAnnounceTx|TestAnnounceTxMetadataError)$' -count=1
  run_go_json_test "TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool" \
    "${DEV_ENV}" --go -- go -C "${GO_MODULE_ROOT}" test -json ./node -run '^TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool$' -count=1
  echo "[${GATE_TAG}] Stage 6/6: Go PV/shadow consensus checks"
  run_go_json_test \
    "TestPV14_CollectValues_AllOK,TestPV14_CollectValues_WithError,TestPV14_DeterministicReplay_MultiTxBlock_Parity,TestPV14_FirstTxError_AllValid,TestPV14_FirstTxError_Empty,TestPV14_FirstTxError_FirstByIndex,TestPV14_FirstTxError_SingleError,TestPV14_RunTxValidationWorkers_CancelledContext,TestPV14_RunTxValidationWorkers_ValidP2PK,TestPV14_RunTxValidationWorkers_WithSigCache,TestPV14_SigCache_HitMissTracking,TestPV14_SigCheckQueue_AssertFlushedNonEmpty,TestPV14_SigCheckQueue_FlushEmpty,TestPV14_SigCheckQueue_NilErrOnFail,TestPV14_ValidateTxLocal_WitnessUnderflow,TestPV14_WorkerPool_EmptyTasks,TestPV14_WorkerPool_PanicRecovery" \
    "${DEV_ENV}" --go -- go -C "${GO_MODULE_ROOT}" test -json ./consensus/ -run 'TestParallel|TestPV|TestShadow' -count=1 -timeout=120s
  echo "[${GATE_TAG}] PASS"
  exit 0
fi

run_stage "Stage 1/8: dry-run storage parity" \
  "${DEV_ENV}" -- bash -lc "cd '${REPO_ROOT}' && bash scripts/test_node_dry_run_parity.sh"

run_stage "Stage 2/8: storage writer-lock parity" \
  "${DEV_ENV}" -- bash -lc "cd '${REPO_ROOT}' && bash scripts/test_node_storage_lock_parity.sh datadir"

run_stage "Stage 3/8: atomic parent writer-lock parity" \
  "${DEV_ENV}" -- bash -lc "cd '${REPO_ROOT}' && bash scripts/test_node_storage_lock_parity.sh atomic-parent"

run_stage "Stage 4/8: live Go↔Rust devnet RPC parity smoke" \
  "${REPO_ROOT}/scripts/devnet-rpc-parity-smoke.sh"

run_stage "Stage 5/8: live Go↔Rust P2P interop coverage" \
  "${DEV_ENV}" -- bash -lc "cd '${GO_MODULE_ROOT}' && RUBIN_P2P_INTEROP=1 go test ./node/p2p -run '^TestRustInterop' -count=1"

run_stage "Stage 6/8: Go relay + txpool lifecycle parity checks" \
  "${DEV_ENV}" -- bash -lc "cd '${GO_MODULE_ROOT}' && go test ./node/p2p -run '^(TestAnnounceTx|TestAnnounceTxMetadataError)$' -count=1 && go test ./node -run '^TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool$' -count=1"

run_stage "Stage 7/8: Rust relay + txpool lifecycle parity checks" \
  "${DEV_ENV}" -- bash -lc "cd '${RUST_MODULE_ROOT}' && cargo test -p rubin-node handle_received_tx_with_valid_fixture_stores_and_relays -- --test-threads=1 && cargo test -p rubin-node announce_tx_uses_real_metadata_for_relay_pool_priority -- --test-threads=1 && cargo test -p rubin-node apply_block_with_reorg_tip_extension_with_pool -- --test-threads=1 && cargo test -p rubin-node apply_block_with_reorg_tip_extension_removes_conflicting_pool_spends -- --test-threads=1"

run_stage "Stage 8/8: PV/shadow parity soak gate" \
  "${REPO_ROOT}/scripts/pv-soak-ci-gate.sh" --report "${PV_REPORT_PATH}"

HEAD_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
TIMESTAMP_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

python3 - <<'PY' "${REPORT_PATH}" "${PV_REPORT_PATH}" "${HEAD_SHA}" "${TIMESTAMP_UTC}"
import json
import pathlib
import sys

report_path = pathlib.Path(sys.argv[1])
pv_report_path = pathlib.Path(sys.argv[2])
head_sha = sys.argv[3]
timestamp_utc = sys.argv[4]

pv_report = {}
if pv_report_path.exists():
    pv_report = json.loads(pv_report_path.read_text())

report = {
    "schema_version": 1,
    "gate": "node-runtime-total-parity",
    "verdict": "PASS",
    "head_sha": head_sha,
    "timestamp_utc": timestamp_utc,
    "stages": [
        {
            "name": "dry_run_parity",
            "command": "bash scripts/test_node_dry_run_parity.sh",
        },
        {
            "name": "storage_lock_parity",
            "command": "bash scripts/test_node_storage_lock_parity.sh datadir",
        },
        {
            "name": "atomic_parent_storage_lock_parity",
            "command": "bash scripts/test_node_storage_lock_parity.sh atomic-parent",
        },
        {
            "name": "live_devnet_rpc_smoke",
            "command": "./scripts/devnet-rpc-parity-smoke.sh",
        },
        {
            "name": "live_go_rust_p2p_interop",
            "command": "RUBIN_P2P_INTEROP=1 go test ./node/p2p -run ^TestRustInterop -count=1",
        },
        {
            "name": "go_relay_and_txpool_lifecycle",
            "command": "go test ./node/p2p -run ^(TestAnnounceTx|TestAnnounceTxMetadataError)$ -count=1 && go test ./node -run ^TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool$ -count=1",
        },
        {
            "name": "rust_relay_and_txpool_lifecycle",
            "command": "cargo test -p rubin-node handle_received_tx_with_valid_fixture_stores_and_relays -- --test-threads=1 && cargo test -p rubin-node announce_tx_uses_real_metadata_for_relay_pool_priority -- --test-threads=1 && cargo test -p rubin-node apply_block_with_reorg_tip_extension_with_pool -- --test-threads=1 && cargo test -p rubin-node apply_block_with_reorg_tip_extension_removes_conflicting_pool_spends -- --test-threads=1",
        },
        {
            "name": "pv_shadow_soak_gate",
            "command": f"./scripts/pv-soak-ci-gate.sh --report {pv_report_path}",
            "report": pv_report,
        },
    ],
}

report_path.write_text(json.dumps(report, indent=2) + "\n")
print(f"[node-runtime-total-parity] Report written to {report_path}")
print(f"[node-runtime-total-parity] Verdict: {report['verdict']}")
PY

echo "[node-runtime-total-parity] PASS"
