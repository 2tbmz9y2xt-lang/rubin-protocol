#!/usr/bin/env python3
"""Fail-closed relevance gate for the expensive test CI job."""

from __future__ import annotations

import json
import math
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
_PREINSTALL_COMPANION_GROUPS = (GO_ROUTE_COMPANION_GROUP_1, GO_ROUTE_COMPANION_GROUP_2, GO_ROUTE_COMPANION_GROUP_3)
GENESIS_GO_PATH = "clients/go/node/chainstate.go"
GENESIS_FIXTURE_PATH = "conformance/fixtures/CV-DEVNET-GENESIS.json"
GENESIS_VECTORS_PATH = "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisVectors.lean"
GENESIS_DEVNET_FIXTURES = frozenset({
    "conformance/fixtures/devnet/devnet-vault-create-01.json",
    "conformance/fixtures/devnet/devnet-htlc-claim-01.json",
    "conformance/fixtures/devnet/devnet-multisig-spend-01.json",
})
GENESIS_COMPANION_DOMAIN = frozenset({
    "tools/gen_cv_da_integrity.py", "tools/gen_conformance_matrix.py", "tools/check_formal_coverage.py", "tools/tests/test_check_formal_coverage.py",
    "conformance/runner/run_cv_bundle.py", "conformance/runner/test_run_cv_bundle_go_profile.py", "conformance/MATRIX.md", "conformance/fixtures/CHANGELOG.md",
    "conformance/fixtures/protocol/da_admission_expected_v1.json", "conformance/fixtures/devnet/devnet-vault-create-01.json", "conformance/fixtures/devnet/devnet-htlc-claim-01.json", "conformance/fixtures/devnet/devnet-multisig-spend-01.json",
    "conformance/fixtures/CV-BLOCK-BASIC.json", "conformance/fixtures/CV-DA-INTEGRITY.json", "conformance/fixtures/CV-DEVNET-CHAIN.json", "conformance/fixtures/CV-DEVNET-GENESIS.json",
    "conformance/fixtures/CV-DEVNET-MATURITY.json", "conformance/fixtures/CV-DEVNET-SIGHASH-CHAINID.json", "conformance/fixtures/CV-DEVNET-SUBSIDY.json", "conformance/fixtures/CV-POW.json",
    "conformance/fixtures/CV-PV-CACHE.json", "conformance/fixtures/CV-PV-CURSOR.json", "conformance/fixtures/CV-PV-DA.json", "conformance/fixtures/CV-PV-DAG.json",
    "conformance/fixtures/CV-PV-ERR.json", "conformance/fixtures/CV-PV-MIXED.json", "conformance/fixtures/CV-PV-STRESS.json", "conformance/fixtures/CV-REPLAY.json",
    "conformance/fixtures/CV-SIG.json", "conformance/fixtures/CV-SUBSIDY.json", "conformance/fixtures/CV-TIMESTAMP.json",
    "rubin-formal/proof_coverage.json", "rubin-formal/refinement_bridge.json", "rubin-formal/traces/go_trace_v1.jsonl",
    "rubin-formal/RubinFormal/BlockBasicV1.lean", "rubin-formal/RubinFormal/BlockHeaderRoundtrip.lean", "rubin-formal/RubinFormal/WitnessCommitmentSelectorCases.lean",
    "rubin-formal/RubinFormal/BlockTimestampBehavioral.lean", "rubin-formal/RubinFormal/DaIntegrityBehavioral.lean", "rubin-formal/RubinFormal/ErrorPriority.lean",
    "rubin-formal/RubinFormal/Refinement/GoTraceV1.lean", "rubin-formal/RubinFormal/Refinement/GoTraceV1Check.lean",
    "rubin-formal/RubinFormal/Conformance/CVBlockBasicVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDaIntegrityVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetChainVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVDevnetMaturityVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetSighashChainidVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVDevnetSubsidyVectors.lean", "rubin-formal/RubinFormal/Conformance/CVPowVectors.lean", "rubin-formal/RubinFormal/Conformance/CVReplayVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVSigVectors.lean", "rubin-formal/RubinFormal/Conformance/CVSubsidyVectors.lean", "rubin-formal/RubinFormal/Conformance/CVTimestampVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVBlockBasicReplay.lean", "rubin-formal/RubinFormal/Conformance/CVDaIntegrityReplay.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetChainReplay.lean",
    "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisReplay.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetSubsidyReplay.lean", "rubin-formal/RubinFormal/Conformance/CVPowReplay.lean",
    "rubin-formal/RubinFormal/Conformance/CVReplayReplay.lean", "rubin-formal/RubinFormal/Conformance/CVSigReplay.lean", "rubin-formal/RubinFormal/Conformance/CVSubsidyReplay.lean",
    "rubin-formal/RubinFormal/Conformance/CVTimestampReplay.lean",
})
GENESIS_J0_BLOB = "1f9afea05a1f2afbcea1665be57dbc516f736e02"
GENESIS_J1_BLOB = "30c9fcb21cfba94ce3b0beeb5b834553a5588803"
RUST_TREE_PATH = "clients/rust"
RUST_FROZEN_TREE = "fb6964b99cbeeb8a718f10058f423931f8a697c7"
CANONICAL_REPO = "2tbmz9y2xt-lang/rubin-protocol"
MAIN_REF = "refs/heads/main"
ZERO_OID = "0" * 40
FIPS_EVENTS = frozenset({"schedule", "workflow_dispatch"})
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

def _check_clean_checkout(run: GitRunner) -> str | None:
    status = _run_git(run, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    return "checkout is dirty or unreadable" if (status.returncode != 0 or status.stdout) else None

def _verify_ancestry_and_clean(base: str, head: str, run: GitRunner) -> str | None:
    if _run_git(run, ["merge-base", "--is-ancestor", base, head]).returncode != 0:
        return f"base commit {base} is not an ancestor of {head}"
    return _check_clean_checkout(run)

def _verify_route_pair(base_sha: str, head_sha: str, run: GitRunner) -> tuple[str, str, str | None]:
    base, head, error = _verify_commit_pair(base_sha, head_sha, run)
    return ("", "", error) if error is not None else (base, head, _verify_ancestry_and_clean(base, head, run))

def _parse_tree_entry(entry: bytes) -> tuple[str, str, str, str] | None:
    if b"\t" not in entry:
        return None
    meta_raw, path_raw = entry.split(b"\t", 1)
    try:
        meta, path = meta_raw.decode("ascii").split(" "), path_raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(meta) == 3 and _is_hex40(meta[2]) and _is_valid_diff_path(path):
        return path, meta[0], meta[1], meta[2].lower()
    return None

def _read_tree_entry(rev: str, path: str, run: GitRunner) -> tuple[tuple[str, str, str] | None, str | None]:
    proc = _run_git(run, ["ls-tree", "-z", rev, "--", path])
    if proc.returncode != 0:
        return None, f"git ls-tree failed for {rev}:{path}"
    if not proc.stdout:
        return None, None
    if not proc.stdout.endswith(b"\0"):
        return None, f"malformed tree entry for {rev}:{path}"
    parts = proc.stdout[:-1].split(b"\0")
    parsed = _parse_tree_entry(parts[0]) if len(parts) == 1 else None
    if parsed is None or parsed[0] != path:
        return None, f"malformed tree entry for {rev}:{path}"
    return (parsed[1], parsed[2], parsed[3]), None

def _is_blob_pin(entry: tuple[str, str, str] | None, oid: str) -> bool:
    return entry == ("100644", "blob", oid)

def _is_tree_pin(entry: tuple[str, str, str] | None, oid: str) -> bool:
    return entry == ("040000", "tree", oid)

def _reject_json_const(token: str) -> object:
    raise ValueError(f"non-JSON constant: {token}")

def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite float: {token}")
    return val

def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate JSON key")
    return out

def _is_json_false(raw: object) -> bool:
    if not isinstance(raw, str) or not raw:
        return False
    try:
        val = json.loads(raw, parse_constant=_reject_json_const, parse_float=_parse_finite_float, object_pairs_hook=_unique_json_pairs)
    except (ValueError, TypeError, OverflowError, RecursionError, UnicodeError):
        return False
    return type(val) is bool and val is False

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

def _record_is_eligible_go(status: str, paths: tuple[str, ...], tree_b: dict[str, str], tree_h: dict[str, str]) -> bool:
    return all(_is_eligible_go_endpoint(tid, path, tree_b, tree_h) for tid, _tree, path in _record_checks(status, paths, tree_b, tree_h))

def _genesis_companions_ok(has_g: bool, companions: set[str], require_devnet: bool) -> bool:
    if not has_g or GENESIS_FIXTURE_PATH not in companions:
        return False
    if require_devnet:
        return GENESIS_VECTORS_PATH in companions and GENESIS_DEVNET_FIXTURES <= companions
    return companions == {GENESIS_FIXTURE_PATH} or GENESIS_VECTORS_PATH in companions

def _matches_genesis_group(records: list[tuple[str, tuple[str, ...]]], tree_b: dict[str, str], tree_h: dict[str, str], *, require_devnet: bool = False) -> bool:
    has_g, companions = False, set()
    for status, paths in records:
        if _record_is_eligible_go(status, paths, tree_b, tree_h):
            has_g = has_g or (status == "M" and paths == (GENESIS_GO_PATH,))
        elif status == "M" and paths[0] in GENESIS_COMPANION_DOMAIN:
            companions.add(paths[0])
        else:
            return False
    return _genesis_companions_ok(has_g, companions, require_devnet)

def _matches_companion_group(other: set[str]) -> bool:
    return not other or any(other <= group for group in _PREINSTALL_COMPANION_GROUPS)

def _classify_go_endpoints(records: list[tuple[str, tuple[str, ...]]], endpoints: list[tuple[str, str]], tree_b: dict[str, str], tree_h: dict[str, str]) -> GoRouteDecision:
    go_count, other = 0, set()
    for tree_id, path in endpoints:
        if _is_eligible_go_endpoint(tree_id, path, tree_b, tree_h):
            go_count += 1
        else:
            other.add(path)
    if go_count == 0:
        return GoRouteDecision(False, "no eligible Go files changed", True, len(endpoints))
    if _matches_companion_group(other) or _matches_genesis_group(records, tree_b, tree_h):
        return GoRouteDecision(True, "eligible Go-only diff", True, len(endpoints))
    return GoRouteDecision(False, "paths outside eligible Go route domain", True, len(endpoints))

def _load_pair_trees(base: str, head: str, records: list[tuple[str, tuple[str, ...]]], run: GitRunner, path_present: Callable[[str], bool]) -> tuple[list[tuple[str, str]], dict[str, str], dict[str, str], str | None, bool]:
    tree_b, err_b = _load_tree_modes(base, run)
    if err_b is not None:
        return [], {}, {}, err_b, False
    tree_h, err_h = _load_tree_modes(head, run)
    if err_h is not None:
        return [], {}, {}, err_h, False
    endpoints, non_regular, ep_err = _resolve_endpoints(records, tree_b, tree_h)
    if ep_err is not None:
        return [], {}, {}, ep_err, False
    cfg = _has_forbidden_config(tree_b, tree_h, path_present)
    if cfg is not None:
        return endpoints, {}, {}, cfg, True
    if non_regular:
        return endpoints, {}, {}, "type change or non-regular path in diff", True
    return endpoints, tree_b, tree_h, None, False

def _classify_diff_against_trees(base: str, head: str, records: list[tuple[str, tuple[str, ...]]], run: GitRunner, path_present: Callable[[str], bool]) -> GoRouteDecision:
    endpoints, tree_b, tree_h, err, valid_dual = _load_pair_trees(base, head, records, run, path_present)
    return GoRouteDecision(False, err, valid_dual, len(endpoints)) if err is not None else _classify_go_endpoints(records, endpoints, tree_b, tree_h)

def _diff_had_incomplete_detection(stderr: bytes | None) -> bool:
    lowered = (stderr or b"").lower()
    return any(tok in lowered for tok in _INCOMPLETE_DIFF_STDERR_TOKENS)

def _load_strict_pair(base: str, head: str, run: GitRunner, path_present: Callable[[str], bool]) -> tuple[list[tuple[str, tuple[str, ...]]], list[tuple[str, str]], dict[str, str], dict[str, str], str | None]:
    diff = _run_git(run, ["diff", "--name-status", "-z", "--find-renames", "--find-copies", "--find-copies-harder", f"{base}..{head}"])
    if diff.returncode != 0:
        return [], [], {}, {}, f"git diff failed for {base}..{head}"
    if _diff_had_incomplete_detection(diff.stderr):
        return [], [], {}, {}, "incomplete rename/copy detection on strict route"
    if diff.stdout == b"":
        return [], [], {}, {}, "empty diff not allowed on strict route"
    records, err = parse_name_status_records(diff.stdout)
    if err is not None:
        return [], [], {}, {}, err
    endpoints, tree_b, tree_h, err, _ = _load_pair_trees(base, head, records, run, path_present)
    return ([], [], {}, {}, err) if err is not None else (records, endpoints, tree_b, tree_h, None)

def _check_root_modules(tree_b: dict[str, str], tree_h: dict[str, str]) -> str | None:
    for mod_file in sorted(GO_ROOT_MOD_FILES):
        if tree_b.get(mod_file) not in REGULAR_BLOB_MODES or tree_h.get(mod_file) not in REGULAR_BLOB_MODES:
            return f"missing or non-regular Go module root: {mod_file}"
    return None

def _find_rust_copy_source(records: list[tuple[str, tuple[str, ...]]]) -> str | None:
    for status, paths in records:
        if status[0] == "C" and (paths[0] == RUST_TREE_PATH or paths[0].startswith(f"{RUST_TREE_PATH}/")):
            return paths[0]
    return None

def _check_frozen_rust_pair(base: str, head: str, run: GitRunner) -> str | None:
    for rev, label in ((base, "base"), (head, "head")):
        entry, err = _read_tree_entry(rev, RUST_TREE_PATH, run)
        if err is not None:
            return err
        if not _is_tree_pin(entry, RUST_FROZEN_TREE):
            return f"{label} Rust tree does not match frozen pin"
    return None

def _evaluate_strict_diff(base: str, head: str, run: GitRunner, path_present: Callable[[str], bool], *, transition: bool) -> GoRouteDecision:
    records, endpoints, tree_b, tree_h, err = _load_strict_pair(base, head, run, path_present)
    if err is not None:
        return GoRouteDecision(False, err, False)
    if transition:
        return GoRouteDecision(True, "initial148 main push Go-only profile", True, len(endpoints)) if _matches_genesis_group(records, tree_b, tree_h, require_devnet=True) else GoRouteDecision(False, "main push transition diff outside required genesis group", False, len(endpoints))
    mod_err = _check_root_modules(tree_b, tree_h)
    if mod_err is not None:
        return GoRouteDecision(False, mod_err, False)
    rust_src = _find_rust_copy_source(records)
    return GoRouteDecision(False, f"Rust copy source not allowed on installed route: {rust_src}", False, len(endpoints)) if rust_src is not None else GoRouteDecision(True, "installed Go-only profile", True, len(endpoints))

def _evaluate_installed_pair(base: str, head: str, run: GitRunner, path_present: Callable[[str], bool]) -> GoRouteDecision:
    head_j, err = _read_tree_entry(head, GENESIS_FIXTURE_PATH, run)
    if err is not None:
        return GoRouteDecision(False, err, False)
    if _is_blob_pin(head_j, GENESIS_J0_BLOB):
        return GoRouteDecision(False, "restored pre-installation genesis fixture uses dual route", True)
    if not _is_blob_pin(head_j, GENESIS_J1_BLOB):
        return GoRouteDecision(False, "installed head genesis fixture mismatch", False)
    rust_err = _check_frozen_rust_pair(base, head, run)
    return GoRouteDecision(False, rust_err, False) if rust_err is not None else _evaluate_strict_diff(base, head, run, path_present, transition=False)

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

def decide_go_route(event_name: str, base_sha: str, head_sha: str, run: GitRunner = subprocess.run, path_present: Callable[[str], bool] = os.path.lexists) -> GoRouteDecision:
    if not isinstance(event_name, str) or not EVENT_NAME_RE.fullmatch(event_name):
        return GoRouteDecision(False, "missing or invalid event name", False)
    if event_name not in GO_ROUTE_EVENTS:
        return GoRouteDecision(False, f"event {event_name} uses dual route", True)
    base, head, error = _verify_route_pair(base_sha, head_sha, run)
    if error is not None:
        return GoRouteDecision(False, error, False)
    base_j, j_err = _read_tree_entry(base, GENESIS_FIXTURE_PATH, run)
    if j_err is not None:
        return GoRouteDecision(False, j_err, False)
    return _evaluate_installed_pair(base, head, run, path_present) if _is_blob_pin(base_j, GENESIS_J1_BLOB) else _evaluate_verified_pair(base, head, run, path_present)

def _verify_push_event(event_name: str, repo: str, ref: str, created_json: str, deleted_json: str, forced_json: str) -> str | None:
    if (event_name, repo, ref) != ("push", CANONICAL_REPO, MAIN_REF):
        return "main push route requires canonical refs/heads/main push event"
    for label, raw in (("created", created_json), ("deleted", deleted_json), ("forced", forced_json)):
        if not _is_json_false(raw):
            return f"push flag {label} must be JSON false"
    return None

def _verify_push_commits(before_sha: str, after_sha: str, event_sha: str, run: GitRunner) -> tuple[str, str, str | None]:
    if not _is_hex40(event_sha):
        return "", "", "missing or invalid push event SHA"
    before, after, err = _verify_route_pair(before_sha, after_sha, run)
    if err is not None:
        return "", "", err
    if ZERO_OID in (before, after) or before == after or after != event_sha.lower():
        return "", "", "invalid push commit identity"
    return before, after, None

def _verify_push_pins(before: str, after: str, run: GitRunner) -> tuple[tuple[str, str, str] | None, str | None]:
    head_j, err = _read_tree_entry(after, GENESIS_FIXTURE_PATH, run)
    if err is not None:
        return None, err
    if not _is_blob_pin(head_j, GENESIS_J1_BLOB):
        return None, "main push head genesis fixture mismatch"
    rust_err = _check_frozen_rust_pair(before, after, run)
    return (None, rust_err) if rust_err is not None else _read_tree_entry(before, GENESIS_FIXTURE_PATH, run)

def decide_main_push_route(event_name: str, repo: str, ref: str, before_sha: str, after_sha: str, event_sha: str, created_json: str, deleted_json: str, forced_json: str, run: GitRunner = subprocess.run, path_present: Callable[[str], bool] = os.path.lexists) -> GoRouteDecision:
    ev_err = _verify_push_event(event_name, repo, ref, created_json, deleted_json, forced_json)
    if ev_err is not None:
        return GoRouteDecision(False, ev_err, False)
    before, after, err = _verify_push_commits(before_sha, after_sha, event_sha, run)
    if err is not None:
        return GoRouteDecision(False, err, False)
    base_j, pin_err = _verify_push_pins(before, after, run)
    if pin_err is not None:
        return GoRouteDecision(False, pin_err, False)
    if _is_blob_pin(base_j, GENESIS_J1_BLOB):
        return _evaluate_strict_diff(before, after, run, path_present, transition=False)
    return _evaluate_strict_diff(before, after, run, path_present, transition=True) if _is_blob_pin(base_j, GENESIS_J0_BLOB) else GoRouteDecision(False, "unrecognized base genesis fixture for main push", False)

def _verify_fips_commit(event_name: str, repo: str, ref: str, event_sha: str, run: GitRunner) -> tuple[str, str | None]:
    if (repo, ref) != (CANONICAL_REPO, MAIN_REF) or event_name not in FIPS_EVENTS:
        return "", "nightly route requires canonical refs/heads/main schedule or workflow_dispatch"
    if not _is_hex40(event_sha) or event_sha.lower() == ZERO_OID:
        return "", "missing or invalid nightly event SHA"
    head = event_sha.lower()
    if not (_verify_commit_oid(head, head, run) and _verify_commit_oid("HEAD", head, run)):
        return "", f"nightly checkout HEAD does not match {head}"
    return head, _check_clean_checkout(run)

def decide_fips_route(event_name: str, repo: str, ref: str, event_sha: str, run: GitRunner = subprocess.run) -> GoRouteDecision:
    head, err = _verify_fips_commit(event_name, repo, ref, event_sha, run)
    if err is not None:
        return GoRouteDecision(False, err, False)
    head_j, j_err = _read_tree_entry(head, GENESIS_FIXTURE_PATH, run)
    if j_err is not None:
        return GoRouteDecision(False, j_err, False)
    if _is_blob_pin(head_j, GENESIS_J0_BLOB):
        return GoRouteDecision(False, "pre-installation genesis fixture uses dual nightly profile", True)
    if not _is_blob_pin(head_j, GENESIS_J1_BLOB):
        return GoRouteDecision(False, "unrecognized nightly genesis fixture", False)
    head_r, r_err = _read_tree_entry(head, RUST_TREE_PATH, run)
    if r_err is not None:
        return GoRouteDecision(False, r_err, False)
    return GoRouteDecision(True, "installed genesis fixture uses Go nightly profile", True) if _is_tree_pin(head_r, RUST_FROZEN_TREE) else GoRouteDecision(False, "installed nightly Rust tree mismatch", False)

def _run_go_route_cli(decision: GoRouteDecision | None = None) -> int:
    output_path = os.environ.get("GITHUB_OUTPUT", "")
    if not output_path:
        print("ERROR: missing GITHUB_OUTPUT", file=sys.stderr)
        return 1
    if decision is None:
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

def _dispatch_route_cli(mode: str) -> int:
    env = os.environ.get
    if mode == "--go-route":
        return _run_go_route_cli()
    if mode == "--main-push-route":
        return _run_go_route_cli(decide_main_push_route(env("GITHUB_EVENT_NAME", ""), env("GITHUB_REPOSITORY", ""), env("GITHUB_REF", ""), env("RUBIN_PUSH_BEFORE_SHA", ""), env("RUBIN_PUSH_AFTER_SHA", ""), env("GITHUB_SHA", ""), env("RUBIN_PUSH_CREATED_JSON", ""), env("RUBIN_PUSH_DELETED_JSON", ""), env("RUBIN_PUSH_FORCED_JSON", "")))
    return _run_go_route_cli(decide_fips_route(env("GITHUB_EVENT_NAME", ""), env("GITHUB_REPOSITORY", ""), env("GITHUB_REF", ""), env("GITHUB_SHA", "")))

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        decision = decide(os.environ.get("GITHUB_EVENT_NAME", ""), os.environ.get("RUBIN_TEST_RELEVANCE_BASE_SHA", ""))
        print(("RUN" if decision.run_test else "SKIP") + f": {_safe_diag(decision.reason)}")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"run_test={'true' if decision.run_test else 'false'}\n")
        return 0
    if len(args) == 1 and args[0] in {"--go-route", "--main-push-route", "--fips-route"}:
        return _dispatch_route_cli(args[0])
    print(f"ERROR: unrecognized arguments: {_safe_diag(' '.join(args))}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
