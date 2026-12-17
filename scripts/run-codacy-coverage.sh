#!/usr/bin/env bash
set -euo pipefail

[[ $# -le 1 ]] || { echo "ERROR: usage: $0 [repo_root]" >&2; exit 2; }
case "${RUBIN_GO_ONLY:-}" in "") go_only=0 ;; 1) go_only=1 ;; *) printf 'ERROR: invalid RUBIN_GO_ONLY value: %s\n' "${RUBIN_GO_ONLY}" >&2; exit 2 ;; esac
[[ $# -eq 0 || ( -n "${1:-}" && "${1:-}" != -* && -d "${1:-}" ) ]] || { echo "ERROR: invalid repository root argument: ${1:-}" >&2; exit 2; }
repo_root="${1:-$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
repo_root="$(CDPATH='' cd -- "$repo_root" && pwd)"
go_cover_out="${GO_COVER_OUT:-$repo_root/clients/go/coverage.out}"
rust_lcov_out="${RUST_LCOV_OUT:-$repo_root/clients/rust/lcov.info}"
check_target() {
  local label="$1" target="$2" base
  [[ -n "$target" && "$target" != */ && "$target" != *$'\n'* ]] || { echo "ERROR: invalid ${label} destination: ${target:-<empty>}" >&2; return 2; }
  base="$(basename -- "$target")"
  [[ "$base" != "." && "$base" != ".." && "$base" != "/" && ! -L "$target" && ! -d "$target" && ( ! -e "$target" || -f "$target" ) ]] || { echo "ERROR: refusing invalid or symlink ${label} destination: ${target}" >&2; return 2; }
}
canonical_path() {
  local raw="$1" cur="/" i last seg
  local segs=()
  [[ "$raw" == /* && "$raw" != *$'\n'* ]] || return 1
  IFS=/ read -r -a segs <<< "$raw"; [[ "${#segs[@]}" -gt 0 ]] || return 1
  last=$(( ${#segs[@]} - 1 ))
  for (( i = 0; i <= last; i++ )); do
    seg="${segs[i]}"
    if [[ -z "$seg" || "$seg" == "." ]]; then [[ "$seg" != "." || -d "$cur" || ( ! -e "$cur" && ! -L "$cur" ) ]] || return 1; continue; fi
    if [[ "$seg" == ".." ]]; then [[ -d "$cur" || ( ! -e "$cur" && ! -L "$cur" ) ]] || return 1; cur="${cur%/*}"; [[ -n "$cur" ]] || cur="/"; continue; fi
    if [[ "$cur" == "/" ]]; then cur="/$seg"; else cur="$cur/$seg"; fi
    if [[ "$i" -lt "$last" ]]; then
      if [[ -d "$cur" ]]; then cur="$(CDPATH='' cd -P -- "$cur" && pwd -P)" || return 1; elif [[ -e "$cur" || -L "$cur" ]]; then return 1; fi
    elif [[ -d "$cur" && ! -L "$cur" ]]; then cur="$(CDPATH='' cd -P -- "$cur" && pwd -P)" || return 1; fi
  done
  printf '%s\n' "$cur"
}
check_target "Go coverage" "$go_cover_out" || exit $?
[[ "$go_cover_out" == /* ]] || go_cover_out="$PWD/$go_cover_out"
go_canon="$(canonical_path "$go_cover_out")" || { echo "ERROR: invalid Go coverage parent path: $go_cover_out" >&2; exit 2; }
check_target "Go coverage (resolved)" "$go_canon" || exit $?
default_rust_canon="$(canonical_path "$repo_root/clients/rust/lcov.info" 2>/dev/null || true)"
if [[ "$go_only" -eq 1 ]]; then
  rust_canon=""; rust_checks=("$repo_root/clients/rust/lcov.info"); [[ -z "$default_rust_canon" ]] || rust_checks+=("$default_rust_canon")
  if [[ -n "$rust_lcov_out" ]]; then
    [[ "$rust_lcov_out" == /* ]] || rust_lcov_out="$PWD/$rust_lcov_out"
    rust_canon="$(canonical_path "$rust_lcov_out" 2>/dev/null || true)"
    rust_checks+=("$rust_lcov_out" "$(dirname -- "$rust_lcov_out")/lcov.info")
    [[ -z "$rust_canon" ]] || rust_checks+=("$rust_canon" "$(dirname -- "$rust_canon")/lcov.info")
  fi
  if [[ "$go_canon" == "$default_rust_canon" ]] || [[ -n "$rust_canon" && ( "$go_canon" == "$rust_canon" || "$go_canon" == "$(dirname -- "$rust_canon")/lcov.info" ) ]]; then
    echo "ERROR: Go coverage destination aliases Rust coverage destination: $go_cover_out" >&2; exit 2
  fi
  python3 -c 'import os, sys; g = os.path.realpath(sys.argv[1]); bad = [c for c in sys.argv[2:] if os.path.islink(c) and (not os.path.exists(c) or os.path.realpath(c) == g)]; bad and (sys.stderr.write(f"ERROR: Rust coverage symlink aliases or cannot resolve cleanly: {bad[0]}\n"), sys.exit(2))' "$go_canon" "${rust_checks[@]}" || exit $?
  mkdir -p -- "$(dirname -- "$go_cover_out")"; rm -f -- "$go_cover_out"
else
  check_target "Rust coverage" "$rust_lcov_out" || exit $?
  [[ "$rust_lcov_out" == /* ]] || rust_lcov_out="$PWD/$rust_lcov_out"
  rust_canon="$(canonical_path "$rust_lcov_out")" || { echo "ERROR: invalid Rust coverage parent path: $rust_lcov_out" >&2; exit 2; }
  check_target "Rust coverage (resolved)" "$rust_canon" || exit $?
  rust_lcov_dir="$(dirname -- "$rust_lcov_out")"
  rust_inter_canon="$(dirname -- "$rust_canon")/lcov.info"
  check_target "Rust coverage intermediate" "$rust_lcov_dir/lcov.info" || exit $?
  check_target "Rust coverage intermediate (resolved)" "$rust_inter_canon" || exit $?
  [[ "$go_canon" != "$rust_canon" && "$go_canon" != "$rust_inter_canon" ]] || { echo "ERROR: Go and Rust coverage destinations alias: $go_cover_out" >&2; exit 2; }
  mkdir -p -- "$(dirname -- "$go_cover_out")" "$rust_lcov_dir"
  rm -f -- "$go_cover_out" "$rust_lcov_out" "$rust_lcov_dir/lcov.info"
fi

go_raw=""; go_filtered=""
# shellcheck disable=SC2329
cleanup_temps() { [[ -z "${go_raw}" ]] || rm -f -- "${go_raw}"; [[ -z "${go_filtered}" ]] || rm -f -- "${go_filtered}"; }

run_go_coverage() {
  local go_dir raw_pkgs line filtered_lib_pkgs sorted_pkgs
  local pkgs=()
  go_dir="$(dirname -- "$go_cover_out")"; cd "$repo_root/clients/go"
  # Keep the Codacy gate scoped to runtime libraries plus the entrypoints
  # added in the devnet RPC track. Unrelated cmd/* tools stay out of scope.
  raw_pkgs="$(go list -tags=rubin_mdbx_fixture ./...)" || { echo "ERROR: go list failed" >&2; return 1; }
  filtered_lib_pkgs=""
  while IFS= read -r line; do [[ -n "$line" && "$line" != */cmd/* ]] || continue; filtered_lib_pkgs+="${line}"$'\n'; done <<< "$raw_pkgs"
  [[ -n "$filtered_lib_pkgs" ]] || { echo "ERROR: go list returned no eligible library packages" >&2; return 1; }
  sorted_pkgs="$({ printf '%s' "$filtered_lib_pkgs"; printf '%s\n' ./cmd/rubin-node ./cmd/rubin-txgen; } | sort -u)" || return 1
  while IFS= read -r line; do [[ -n "$line" ]] || continue; pkgs+=("$line"); done <<< "$sorted_pkgs"
  trap cleanup_temps EXIT
  go_raw="$(mktemp "${go_dir}/coverage.raw.XXXXXX")"; go_filtered="$(mktemp "${go_dir}/coverage.filtered.XXXXXX")"
  go test -tags=rubin_mdbx_fixture -timeout=30m -coverprofile="$go_raw" "${pkgs[@]}" || { echo "ERROR: go test coverage run failed" >&2; return 1; }
  [[ -s "$go_raw" ]] || { echo "ERROR: go test produced empty coverage profile" >&2; return 1; }
  # Exclude only tagged support source; keep production records and counts intact.
  sed '/^github[.]com\/2tbmz9y2xt-lang\/rubin-protocol\/clients\/go\/internal\/mdbx\/mdbx_fixture_cgo[.]go:/d' "$go_raw" > "$go_filtered"
  python3 - "$go_raw" "$go_filtered" "$go_cover_out" <<'PY' || return 1
import os, pathlib, re, sys
raw_p, flt_p, out_p = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
fix = "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/mdbx_fixture_cgo.go:"
prod_re = re.compile(r"^github\.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/([^/:]+)\.go:\d+\.\d+,\d+\.\d+ \d+ \d+$")
try:
    raw_lines = raw_p.read_text(encoding="utf-8").splitlines(True)
    flt_lines = flt_p.read_text(encoding="utf-8").splitlines(True)
except (OSError, UnicodeDecodeError) as exc:
    sys.stderr.write(f"ERROR: failed to read Go coverage profile: {exc}\n")
    sys.exit(1)
if not flt_lines:
    sys.stderr.write("ERROR: filtered Go coverage profile is empty\n")
    sys.exit(1)
if not re.match(r"^mode:[ \t]+\S", flt_lines[0]):
    sys.stderr.write("ERROR: filtered Go coverage profile missing mode header\n")
    sys.exit(1)
data = flt_lines[1:]
if not any(ln.strip() for ln in data):
    sys.stderr.write("ERROR: filtered Go coverage profile has no data rows\n")
    sys.exit(1)
if any(ln.startswith(fix) for ln in data):
    sys.stderr.write("ERROR: filtered Go coverage profile still contains tagged fixture rows\n")
    sys.exit(1)
if not raw_lines or flt_lines != [raw_lines[0]] + [ln for ln in raw_lines[1:] if not ln.startswith(fix)]:
    sys.stderr.write("ERROR: filtered Go coverage profile altered non-fixture rows or counters\n")
    sys.exit(1)
has_prod_mdbx = any((m := prod_re.match(ln.rstrip("\r\n"))) and m.group(1) != "mdbx_fixture_cgo" and not m.group(1).endswith("_test") for ln in data)
if not has_prod_mdbx:
    sys.stderr.write("ERROR: filtered Go coverage profile missing production internal/mdbx rows\n")
    sys.exit(1)
try:
    os.replace(flt_p, out_p)
except OSError as exc:
    sys.stderr.write(f"ERROR: failed to publish Go coverage profile to {out_p}: {exc}\n")
    sys.exit(1)
PY
  go_filtered=""; rm -f -- "$go_raw"; go_raw=""
}

run_rust_coverage() {
  cd "$repo_root/clients/rust"
  cargo tarpaulin --workspace \
    --exclude rubin-consensus-cli \
    --exclude-files crates/rubin-node/src/lib.rs \
    --exclude-files crates/rubin-node/src/blockstore.rs \
    --exclude-files crates/rubin-node/src/chainstate.rs \
    --exclude-files crates/rubin-node/src/coinbase.rs \
    --exclude-files crates/rubin-node/src/genesis.rs \
    --exclude-files crates/rubin-node/src/io_utils.rs \
    --exclude-files crates/rubin-node/src/main.rs \
    --exclude-files crates/rubin-node/src/p2p_runtime.rs \
    --exclude-files crates/rubin-node/src/sync.rs \
    --exclude-files crates/rubin-node/src/bin/* \
    --exclude-files crates/rubin-consensus-cli/src/* \
    --out Lcov \
    --output-dir "$rust_lcov_dir"
}

if [[ "$go_only" -eq 1 ]]; then run_go_coverage; echo "go coverage: $go_cover_out"; exit 0; fi

run_go_coverage &
go_pid=$!
run_rust_coverage &
rust_pid=$!

go_rc=0
rust_rc=0
wait "$go_pid" || go_rc=$?
wait "$rust_pid" || rust_rc=$?

if [[ "$go_rc" -ne 0 || "$rust_rc" -ne 0 ]]; then
  if [[ "$go_rc" -ne 0 ]]; then
    echo "Go coverage failed with exit code $go_rc" >&2
  fi
  if [[ "$rust_rc" -ne 0 ]]; then
    echo "Rust coverage failed with exit code $rust_rc" >&2
  fi
  exit 1
fi

if [[ "$rust_lcov_dir/lcov.info" != "$rust_lcov_out" ]]; then
  mv "$rust_lcov_dir/lcov.info" "$rust_lcov_out"
fi

echo "go coverage: $go_cover_out"
echo "rust lcov: $rust_lcov_out"
