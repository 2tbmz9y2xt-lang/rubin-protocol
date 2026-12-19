#!/usr/bin/env python3
"""Fail-closed relevance gate for the expensive test CI job."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Callable, NamedTuple
import unicodedata


EXACT_INPUTS = {
    ".gitattributes",
    ".github/workflows/ci.yml",
    ".node-version",
    ".clippy.toml",
    ".rustfmt.toml",
    "clippy.toml",
    "go.work",
    "go.work.sum",
    "rust-toolchain",
    "rust-toolchain.toml",
    "rustfmt.toml",
    "evidence/.gitattributes",
    "evidence/runtime-perf/.gitattributes",
    "evidence/runtime-perf/RUST_RUNTIME_PERF_GUARDRAILS.md",
}
PREFIX_INPUTS = (
    ".cargo/", ".github/actions/", "clients/", "conformance/",
    "scripts/", "tools/", "vendor/",
)
DELEGATING_CONFIGS = (
    "go.work",
    "clients/go.work",
    "clients/go/go.work",
    "conformance/go.work",
    ".cargo/config",
    ".cargo/config.toml",
    "clients/.cargo/config",
    "clients/.cargo/config.toml",
    "clients/rust/.cargo/config",
    "clients/rust/.cargo/config.toml",
)
GO_ROUTE_EVENTS = frozenset({"pull_request", "local_candidate"})
GO_MODULE_ROOTS = (("clients/go/", "clients/go/go.mod"), ("conformance/", "conformance/go.mod"))
GO_ROOT_MOD_FILES = frozenset({"clients/go/go.mod", "conformance/go.mod"})
GO_ROUTE_COMPANION_GROUP_1 = frozenset({
    "scripts/devnet-smoke.sh", "scripts/test_node_dry_run_parity.sh",
    "scripts/test_node_storage_lock_parity.sh", "scripts/devnet-go-two-node-full-block.sh",
})
GO_ROUTE_COMPANION_GROUP_2 = frozenset({
    "conformance/fixtures/CV-MEMPOOL.json", "conformance/fixtures/CHANGELOG.md",
    "rubin-formal/RubinFormal/Conformance/CVMempoolVectors.lean",
    "proof_coverage.json", "scripts/ci/run_fuzz_stage2.sh",
})
GO_ROUTE_COMPANION_GROUP_3 = frozenset({"tools/tests/test_ci_formal_relevance.py"})
REGULAR_BLOB_MODES = frozenset({"100644", "100755"})
EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_INCOMPLETE_DIFF_STDERR_TOKENS = (b"renamelimit", b"too many files", b"rename detection", b"copy detection")
GitRunner = Callable[..., subprocess.CompletedProcess[bytes]]


class Decision(NamedTuple):
    run_test: bool
    reason: str
    path_count: int = 0


class GoRouteDecision(NamedTuple):
    go_only: bool
    reason: str
    valid: bool
    path_count: int = 0


def _is_hex40(value: object) -> bool:
    return isinstance(value, str) and bool(HEX40_RE.fullmatch(value))

def _safe_diag(text: str) -> str:
    return text.encode("ascii", "backslashreplace").decode("ascii")

def _run_git(run: GitRunner, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

def _has_control_or_bad_segment(path: str) -> bool:
    return any(unicodedata.category(c) == "Cc" for c in path) or any(p in {"", ".", ".."} for p in path.split("/"))

def _is_valid_diff_path(path: str) -> bool:
    return bool(path) and "\\" not in path and path[0] != "/" and path[1:3] != ":/" and not _has_control_or_bad_segment(path)

def _parse_status_arity(status: str) -> int | None:
    if status in {"A", "D", "M", "T"}:
        return 1
    if len(status) == 4 and status[0] in {"R", "C"} and status[1:].isdigit():
        return 2 if int(status[1:]) <= 100 else None
    return None

def _decode_record_paths(raw_paths: list[bytes]) -> tuple[tuple[str, ...], str | None]:
    try:
        decoded = tuple(item.decode("utf-8") for item in raw_paths)
    except UnicodeDecodeError:
        return (), "malformed diff path"
    return (decoded, None) if all(_is_valid_diff_path(p) for p in decoded) else ((), "invalid diff path")

def _parse_one_record(fields: list[bytes], index: int) -> tuple[tuple[str, tuple[str, ...]], int, str | None]:
    try:
        status = fields[index].decode("ascii")
    except UnicodeDecodeError:
        return ("", ()), index, "malformed diff status"
    arity = _parse_status_arity(status)
    if arity is None:
        return ("", ()), index, f"malformed or unknown diff status: {status or '<empty>'}"
    end = index + 1 + arity
    if end > len(fields):
        return ("", ()), index, "malformed diff record"
    paths, error = _decode_record_paths(fields[index + 1:end])
    return (("", ()), index, error) if error is not None else ((status, paths), end, None)

def parse_name_status_records(data: bytes) -> tuple[list[tuple[str, tuple[str, ...]]], str | None]:
    if not isinstance(data, bytes) or not data or not data.endswith(b"\0"):
        return [], "empty or malformed diff"
    fields, records, index = data[:-1].split(b"\0"), [], 0
    while index < len(fields):
        record, index, error = _parse_one_record(fields, index)
        if error is not None:
            return [], error
        records.append(record)
    return records, None

def parse_name_status(data: bytes) -> tuple[list[str], str | None]:
    records, error = parse_name_status_records(data)
    return ([], error) if error is not None else ([p for _, ps in records for p in ps], None)

def _check_legacy_base(base_sha: str, run: GitRunner) -> str | None:
    if not _is_hex40(base_sha):
        return "missing or invalid pull request base SHA"
    if _run_git(run, ["rev-parse", "--verify", f"{base_sha}^{{commit}}"]).returncode:
        return f"missing pull request base SHA: {base_sha}"
    if _run_git(run, ["merge-base", "--is-ancestor", base_sha, "HEAD"]).returncode:
        return f"pull request base SHA is not an ancestor of HEAD: {base_sha}"
    return None

def _find_delegating_config(path_present: Callable[[str], bool]) -> str | None:
    for path in DELEGATING_CONFIGS:
        if path_present(path):
            return path
    return None

def _classify_legacy_paths(paths: list[str]) -> Decision:
    for path in paths:
        if path in EXACT_INPUTS or path.startswith(PREFIX_INPUTS):
            return Decision(True, f"test input: {path}", len(paths))
    return Decision(False, "no test inputs", len(paths))

def decide(
    event_name: str, base_sha: str,
    run: GitRunner = subprocess.run,
    path_present: Callable[[str], bool] = os.path.lexists,
) -> Decision:
    if event_name != "pull_request":
        return Decision(True, f"event {event_name or '<missing>'} is not pull_request")
    base_error = _check_legacy_base(base_sha, run)
    if base_error is not None:
        return Decision(True, base_error)
    present_cfg = _find_delegating_config(path_present)
    if present_cfg is not None:
        return Decision(True, f"delegating repository config present: {present_cfg}")
    diff = _run_git(run, ["diff", "--name-status", "-z", "--find-renames", "--find-copies", "--find-copies-harder", f"{base_sha}..HEAD"])
    if diff.returncode:
        return Decision(True, f"git diff failed for {base_sha}..HEAD")
    paths, error = parse_name_status(diff.stdout)
    return Decision(True, error) if error else _classify_legacy_paths(paths)

def _verify_commit_oid(ref: str, expected: str, run: GitRunner) -> bool:
    proc = _run_git(run, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if proc.returncode != 0:
        return False
    try:
        return proc.stdout.decode("ascii").strip().lower() == expected
    except UnicodeDecodeError:
        return False

def _verify_commit_pair(base_sha: str, head_sha: str, run: GitRunner) -> tuple[str, str, str | None]:
    if not _is_hex40(base_sha) or not _is_hex40(head_sha):
        return "", "", "missing or invalid base/head SHA"
    base, head = base_sha.lower(), head_sha.lower()
    for ref, expected, label in ((base, base, "base commit"), (head, head, "head commit"), ("HEAD", head, "checkout HEAD")):
        if not _verify_commit_oid(ref, expected, run):
            return "", "", f"{label} does not match {expected}"
    return base, head, None

def _verify_ancestry_and_clean(base: str, head: str, run: GitRunner) -> str | None:
    if _run_git(run, ["merge-base", "--is-ancestor", base, head]).returncode != 0:
        return f"base commit {base} is not an ancestor of {head}"
    status = _run_git(run, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    return "checkout is dirty or unreadable" if (status.returncode != 0 or status.stdout) else None

def _parse_tree_entry(entry: bytes) -> tuple[str, str] | None:
    if b"\t" not in entry:
        return None
    meta_raw, path_raw = entry.split(b"\t", 1)
    try:
        meta, path = meta_raw.decode("ascii").split(" "), path_raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return (path, meta[0]) if (len(meta) == 3 and _is_hex40(meta[2]) and _is_valid_diff_path(path)) else None

def _load_tree_modes(rev: str, run: GitRunner) -> tuple[dict[str, str], str | None]:
    proc = _run_git(run, ["ls-tree", "-r", "-z", rev])
    if proc.returncode != 0:
        return {}, f"git ls-tree failed for {rev}"
    if not proc.stdout:
        return {}, None
    if not proc.stdout.endswith(b"\0"):
        return {}, "malformed tree listing"
    modes: dict[str, str] = {}
    for entry in proc.stdout[:-1].split(b"\0"):
        parsed = _parse_tree_entry(entry)
        if parsed is None or parsed[0] in modes:
            return {}, "malformed tree entry"
        modes[parsed[0]] = parsed[1]
    return modes, None

def _record_checks(status: str, paths: tuple[str, ...], tree_b: dict[str, str], tree_h: dict[str, str]) -> list[tuple[str, dict[str, str], str]]:
    if status[0] == "A":
        return [("H", tree_h, paths[0])]
    if status[0] == "D":
        return [("B", tree_b, paths[0])]
    return [("B", tree_b, paths[0]), ("H", tree_h, paths[-1])]

def _resolve_endpoints(records: list[tuple[str, tuple[str, ...]]], tree_b: dict[str, str], tree_h: dict[str, str]) -> tuple[list[tuple[str, str]], bool, str | None]:
    endpoints, non_regular = [], False
    for status, paths in records:
        non_regular = non_regular or (status == "T")
        for tree_id, tree, path in _record_checks(status, paths, tree_b, tree_h):
            mode = tree.get(path)
            if mode is None:
                return [], False, f"missing {tree_id} tree entry: {path}"
            non_regular = non_regular or (mode not in REGULAR_BLOB_MODES)
            endpoints.append((tree_id, path))
    return endpoints, non_regular, None

def _find_nested_go_module(tree: dict[str, str]) -> str | None:
    for path in tree:
        if path.startswith(("clients/go/", "conformance/")) and path not in GO_ROOT_MOD_FILES and path.rsplit("/", 1)[-1] in {"go.mod", "go.work"}:
            return path
    return None

def _has_forbidden_config(tree_b: dict[str, str], tree_h: dict[str, str], path_present: Callable[[str], bool]) -> str | None:
    for path in DELEGATING_CONFIGS:
        if path in tree_b or path in tree_h or path_present(path):
            return f"delegating repository config present: {path}"
    for tree in (tree_b, tree_h):
        nested = _find_nested_go_module(tree)
        if nested is not None:
            return f"nested Go module file present: {nested}"
    return None

def _is_eligible_go_endpoint(tree_id: str, path: str, tree_b: dict[str, str], tree_h: dict[str, str]) -> bool:
    tree, base = (tree_b if tree_id == "B" else tree_h), path.rsplit("/", 1)[-1]
    if not base.endswith(".go") or len(base) <= 3 or base.startswith("."):
        return False
    for prefix, mod_file in GO_MODULE_ROOTS:
        if path.startswith(prefix):
            return tree.get(mod_file) in REGULAR_BLOB_MODES
    return False

def _classify_go_endpoints(endpoints: list[tuple[str, str]], tree_b: dict[str, str], tree_h: dict[str, str]) -> GoRouteDecision:
    go_count, other = 0, set()
    for tree_id, path in endpoints:
        if _is_eligible_go_endpoint(tree_id, path, tree_b, tree_h):
            go_count += 1
        else:
            other.add(path)
    if go_count == 0:
        return GoRouteDecision(False, "no eligible Go files changed", True, len(endpoints))
    if not other or other <= GO_ROUTE_COMPANION_GROUP_1 or other <= GO_ROUTE_COMPANION_GROUP_2 or other <= GO_ROUTE_COMPANION_GROUP_3:
        return GoRouteDecision(True, "eligible Go-only diff", True, len(endpoints))
    return GoRouteDecision(False, "paths outside eligible Go route domain", True, len(endpoints))

def _classify_diff_against_trees(base: str, head: str, records: list[tuple[str, tuple[str, ...]]], run: GitRunner, path_present: Callable[[str], bool]) -> GoRouteDecision:
    tree_b, err_b = _load_tree_modes(base, run)
    if err_b is not None:
        return GoRouteDecision(False, err_b, False)
    tree_h, err_h = _load_tree_modes(head, run)
    if err_h is not None:
        return GoRouteDecision(False, err_h, False)
    endpoints, non_regular, ep_err = _resolve_endpoints(records, tree_b, tree_h)
    if ep_err is not None:
        return GoRouteDecision(False, ep_err, False)
    cfg = _has_forbidden_config(tree_b, tree_h, path_present)
    if cfg is not None:
        return GoRouteDecision(False, cfg, True, len(endpoints))
    return GoRouteDecision(False, "type change or non-regular path in diff", True, len(endpoints)) if non_regular else _classify_go_endpoints(endpoints, tree_b, tree_h)

def _diff_had_incomplete_detection(stderr: bytes | None) -> bool:
    lowered = (stderr or b"").lower()
    return any(tok in lowered for tok in _INCOMPLETE_DIFF_STDERR_TOKENS)

def _evaluate_verified_pair(base: str, head: str, run: GitRunner, path_present: Callable[[str], bool]) -> GoRouteDecision:
    diff = _run_git(run, ["diff", "--name-status", "-z", "--find-renames", "--find-copies", "--find-copies-harder", f"{base}..{head}"])
    if diff.returncode != 0:
        return GoRouteDecision(False, f"git diff failed for {base}..{head}", False)
    if _diff_had_incomplete_detection(diff.stderr):
        return GoRouteDecision(False, "incomplete rename/copy detection uses dual route", True)
    if diff.stdout == b"":
        return GoRouteDecision(False, "empty diff uses dual route", True, 0)
    records, error = parse_name_status_records(diff.stdout)
    return GoRouteDecision(False, error, False) if error is not None else _classify_diff_against_trees(base, head, records, run, path_present)

def decide_go_route(
    event_name: str, base_sha: str, head_sha: str,
    run: GitRunner = subprocess.run, path_present: Callable[[str], bool] = os.path.lexists,
) -> GoRouteDecision:
    if not isinstance(event_name, str) or not EVENT_NAME_RE.fullmatch(event_name):
        return GoRouteDecision(False, "missing or invalid event name", False)
    if event_name not in GO_ROUTE_EVENTS:
        return GoRouteDecision(False, f"event {event_name} uses dual route", True)
    base, head, error = _verify_commit_pair(base_sha, head_sha, run)
    if error is not None:
        return GoRouteDecision(False, error, False)
    error = _verify_ancestry_and_clean(base, head, run)
    return GoRouteDecision(False, error, False) if error is not None else _evaluate_verified_pair(base, head, run, path_present)

def _run_go_route_cli() -> int:
    output_path = os.environ.get("GITHUB_OUTPUT", "")
    if not output_path:
        print("ERROR: missing GITHUB_OUTPUT", file=sys.stderr)
        return 1
    decision = decide_go_route(os.environ.get("GITHUB_EVENT_NAME", ""), os.environ.get("RUBIN_TEST_RELEVANCE_BASE_SHA", ""), os.environ.get("RUBIN_TEST_RELEVANCE_HEAD_SHA", ""))
    if not decision.valid:
        print(f"ERROR: {_safe_diag(decision.reason)}", file=sys.stderr)
        return 1
    try:
        with Path(output_path).open("a", encoding="utf-8") as output:
            output.write(f"go_only={'true' if decision.go_only else 'false'}\n")
    except OSError as exc:
        print(f"ERROR: cannot write output: {_safe_diag(str(exc))}", file=sys.stderr)
        return 1
    print(("GO_ONLY" if decision.go_only else "DUAL") + f": {_safe_diag(decision.reason)}")
    return 0

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        decision = decide(os.environ.get("GITHUB_EVENT_NAME", ""), os.environ.get("RUBIN_TEST_RELEVANCE_BASE_SHA", ""))
        print(("RUN" if decision.run_test else "SKIP") + f": {_safe_diag(decision.reason)}")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"run_test={'true' if decision.run_test else 'false'}\n")
        return 0
    if args == ["--go-route"]:
        return _run_go_route_cli()
    print(f"ERROR: unrecognized arguments: {_safe_diag(' '.join(args))}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
