#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT=""
OUT_DIR=""
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-root)
      [[ $# -ge 2 ]] || { echo "missing value for $1" >&2; exit 2; }
      REPO_ROOT="$2"
      shift 2
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || { echo "missing value for $1" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    *)
      echo "unknown arg: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$REPO_ROOT" || -z "$OUT_DIR" ]]; then
  echo "usage: $0 --repo-root <repo-root> --output-dir <out-dir>" >&2
  exit 2
fi
go_only=0
case "${RUBIN_GO_ONLY:-}" in
  "") ;;
  1) go_only=1 ;;
  *) echo "ERROR: invalid RUBIN_GO_ONLY value: ${RUBIN_GO_ONLY}" >&2; exit 2 ;;
esac
if [[ "$go_only" -eq 0 ]] && [[ -z "${CARGO_TARGET_DIR:-}" || "$CARGO_TARGET_DIR" != /* ]]; then
  echo "CARGO_TARGET_DIR must be an absolute path" >&2
  exit 2
fi

REPO_ROOT="$(CDPATH='' cd -- "$REPO_ROOT" && pwd)"

mkdir -p "$OUT_DIR"
OUT_DIR="$(CDPATH='' cd -- "$OUT_DIR" && pwd)"

GO_OUT="$OUT_DIR/go_runtime_raw.txt"
GO_JSON="$OUT_DIR/go_metrics.json"
RUST_JSON="$OUT_DIR/rust_metrics.json"
rm -f -- "$GO_OUT" "$GO_JSON"
if [[ "$go_only" -eq 0 ]]; then
  rm -f -- "$RUST_JSON"
fi

CDPATH='' pushd -- "$REPO_ROOT" >/dev/null

go_bench_regex='^(BenchmarkMempoolAddTx|BenchmarkMempoolRelayMetadata|BenchmarkMinerBuildContext|BenchmarkCloneChainState|BenchmarkCopyUtxoSet|BenchmarkConnectBlockWithSuiteContext|BenchmarkConnectBlockParallelSigsWithSuiteContext)$'

set +e
(CDPATH='' cd -- clients/go && go test ./node -run '^$' -bench "$go_bench_regex" -benchmem -count=1) | tee "$GO_OUT"
pipe_rc=("${PIPESTATUS[@]}")
set -e
go_status=${pipe_rc[0]}
tee_status=${pipe_rc[1]}
if [[ $go_status -eq 0 && $tee_status -ne 0 ]]; then
  go_status=$tee_status
fi
if [[ $go_status -eq 0 ]]; then
  set +e
  python3 "$SCRIPT_DIR/parse_go_runtime_metrics.py" --input "$GO_OUT" --output "$GO_JSON"
  go_parse_status=$?
  set -e
  if [[ $go_parse_status -ne 0 ]]; then
    go_status=$go_parse_status
  fi
  if [[ $go_parse_status -eq 0 ]]; then
    set +e
    python3 - "$GO_JSON" <<'PY'
import json, math, pathlib, sys
expected = ("BenchmarkMempoolAddTx", "BenchmarkMempoolRelayMetadata", "BenchmarkMinerBuildContext", "BenchmarkCloneChainState", "BenchmarkCopyUtxoSet", "BenchmarkConnectBlockWithSuiteContext", "BenchmarkConnectBlockParallelSigsWithSuiteContext")
def bad_const(tok): raise ValueError(tok)
def fin_float(tok):
    val = float(tok)
    if not math.isfinite(val): raise ValueError(tok)
    return val
def no_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out: raise ValueError(k)
        out[k] = v
    return out
try: doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="strict"), parse_constant=bad_const, parse_float=fin_float, object_pairs_hook=no_dups)
except (OSError, UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc: raise SystemExit(f"ERROR: incomplete Go runtime benchmarks (invalid JSON: {exc})")
metrics = doc.get("metrics") if isinstance(doc, dict) else None
missing = list(expected) if not isinstance(metrics, dict) else [k for k in expected if not isinstance(metrics.get(k), dict) or isinstance(metrics[k].get("ns_per_op"), bool) or not isinstance(metrics[k].get("ns_per_op"), (int, float)) or not math.isfinite(float(metrics[k]["ns_per_op"])) or float(metrics[k]["ns_per_op"]) < 0]
if missing: raise SystemExit("ERROR: incomplete Go runtime benchmarks (missing: " + ", ".join(missing) + ")")
PY
    go_complete_status=$?
    set -e
    if [[ $go_complete_status -ne 0 ]]; then rm -f -- "$GO_JSON"; go_status=$go_complete_status; fi
  fi
fi
if [[ "$go_only" -eq 1 ]]; then
  popd >/dev/null
  exit $((go_status != 0 ? 1 : 0))
fi

CRITERION_ROOT="$CARGO_TARGET_DIR/criterion"
for path in \
  "$CRITERION_ROOT/rubin_node_txpool" \
  "$CRITERION_ROOT/rubin_node_chainstate_clone" \
  "$CRITERION_ROOT/rubin_node_sync_chain_state_snapshot" \
  "$CRITERION_ROOT/rubin_node_sync" \
  "$CRITERION_ROOT/rubin_node_undo" \
  "$CRITERION_ROOT/rubin_node_miner_mine_one"
do
  rm -rf "$path"
done

set +e
(
  CDPATH='' cd -- clients/rust || exit 2
  if ! cargo clean --workspace; then
    echo "failed to invalidate Rust workspace artifacts" >&2
    exit 2
  fi
  cargo bench -p rubin-node --bench runtime_baseline -- --noplot --sample-size 10 --measurement-time 1
)
rust_status=$?
set -e
if [[ $rust_status -eq 0 ]]; then
  python3 "$SCRIPT_DIR/parse_rust_runtime_metrics.py" \
    --criterion-root "$CRITERION_ROOT" \
    --output "$RUST_JSON"
fi

popd >/dev/null

exit_code=0
if [[ $go_status -ne 0 ]]; then
  exit_code=$((exit_code | 1))
fi
if [[ $rust_status -ne 0 ]]; then
  exit_code=$((exit_code | 2))
fi

exit "$exit_code"
