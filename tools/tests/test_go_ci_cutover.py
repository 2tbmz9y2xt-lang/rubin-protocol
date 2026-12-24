#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import ci_test_relevance as rel_subject

try:
    import yaml
except ImportError:
    yaml = None

_NEED_YAML = unittest.skipUnless(yaml is not None, "PyYAML is required for workflow YAML cutover tests")

REPO_ROOT = Path(__file__).resolve().parents[2]
_WF = REPO_ROOT / ".github" / "workflows"
CI_WORKFLOW, COVERAGE_WORKFLOW, PERF_WORKFLOW, CODEQL_WORKFLOW, DEPSUB_WORKFLOW, FIPS_WORKFLOW = (_WF / n for n in ("ci.yml", "codacy-coverage.yml", "runtime-perf-guardrails.yml", "codeql.yml", "dependency-submission.yml", "fips-only-nightly.yml"))
COVERAGE_SCRIPT, PERF_SUITE, COMPARE_PERF, SELECTOR_PATH, FORMAL_SELECTOR_PATH, LEGACY_SELECTOR_BLOB = REPO_ROOT / "scripts/run-codacy-coverage.sh", REPO_ROOT / "scripts/runtime_perf/run_runtime_perf_suite.sh", REPO_ROOT / "scripts/runtime_perf/compare_runtime_perf.py", REPO_ROOT / "tools/ci_test_relevance.py", REPO_ROOT / "tools/ci_formal_relevance.py", "c2de2ecc28f7a693dd382d7eb2fe92a8e279ab12"
GO_PERF_BENCHMARKS = ("BenchmarkMempoolAddTx", "BenchmarkMempoolRelayMetadata", "BenchmarkMinerBuildContext", "BenchmarkCloneChainState", "BenchmarkCopyUtxoSet", "BenchmarkConnectBlockWithSuiteContext", "BenchmarkConnectBlockParallelSigsWithSuiteContext")

SEVEN_JOBS, MDBX_REQUIRED, NODE_RACE_REQUIRED = ("policy", "security_ai", "formal", "test", "formal_refinement", "conformance_fixtures_drift", "go_race_node"), ("TestTreeRootReadCandidate", "TestTreeRootReadConcurrentEvidenceRaceV1", "TestTreeRootReadConcurrentExpiryV1", "TestTreeRootReadExpiredReaderV1", "TestTreeRootReadFailurePreservationV1", "TestTreeRootReadGenesisV1", "TestTreeRootReadOutcomeV1", "TestTreeRootReadRecordBoundaryV1", "TestTreeRootReadV1"), ("TestMempoolAddTxWaitsForChainStateWriter", "TestMempoolAddTxRejectsWhenWriterInvalidatesSnapshotBeforeAdmission", "TestMempoolAddTxWaitsForPolicyWriterBeforeSnapshot", "TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool", "TestApplyBlockWithReorgRollbackRestoresMempoolAfterPersistFailure")
MDBX_TAGGED, POLICY_STEPS, FORMAL_STEPS = MDBX_REQUIRED + ("TestTreeRootReadFaultV1",), ("go_route", "sensitive_files", "pv_doc", "mainnet_genesis", "keygen_profile", "legacy_exposure", "openssl_cve", "tools_tests", "consensus_openssl"), ("lean_checks", "formal_coverage", "formal_bridge", "formal_claims", "formal_risk", "map_determinism")
REFINEMENT_STEPS, TEST_COMMON_STEPS = ("openssl", "openssl_pq", "setup_go", "go_trace", "lean_expected", "lean_staleness", "lean_build", "refinement_run"), ("openssl_pq", "fips_preflight", "setup_go", "mldsa_smoke", "setup_node", "go_fmt", "conformance_go_fmt", "go_tests", "conformance_go_tests", "go_vet", "conformance_go_vet", "simplicity_drift", "node_parity")
TEST_DUAL_STEPS, TEST_GO_STEPS = ("rust_toolchain", "rust_cache_identity", "cache_cargo_registry", "cache_rust_target", "rust_fmt", "rust_tests", "rust_clippy", "rust_parity"), ("go_cv_full", "go_cv_pv", "go_fuzz_inventory", "go_mdbx_fixture")
ROUTE_ENV = {"EVENT_NAME": "${{ github.event_name }}", "REPO_FULL_NAME": "${{ github.repository }}", "EVENT_SHA": "${{ github.sha }}", "PR_BASE_REF": "${{ github.event.pull_request.base.ref }}", "PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}", "PR_HEAD_SHA": "${{ github.event.pull_request.head.sha }}", "PR_HEAD_REPO": "${{ github.event.pull_request.head.repo.full_name }}"}
PUSH_ROUTE_ENV = ROUTE_ENV | {"EVENT_REF": "${{ github.ref }}", "PUSH_BEFORE_SHA": "${{ github.event.before }}", "PUSH_AFTER_SHA": "${{ github.event.after }}", "PUSH_CREATED_JSON": "${{ toJSON(github.event.created) }}", "PUSH_DELETED_JSON": "${{ toJSON(github.event.deleted) }}", "PUSH_FORCED_JSON": "${{ toJSON(github.event.forced) }}"}
ROUTE_WORKFLOWS = ((CI_WORKFLOW, "policy"), (COVERAGE_WORKFLOW, "coverage"), (PERF_WORKFLOW, "runtime-perf"), (CODEQL_WORKFLOW, "classify"), (DEPSUB_WORKFLOW, "dependency-submission"))
CODEQL_MATRIX = (("go", "autobuild"), ("rust", "none"), ("actions", "none"))
GENESIS_G, GENESIS_J, GENESIS_V = "clients/go/node/chainstate.go", "conformance/fixtures/CV-DEVNET-GENESIS.json", "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisVectors.lean"
GENESIS_D = ("conformance/fixtures/devnet/devnet-vault-create-01.json", "conformance/fixtures/devnet/devnet-htlc-claim-01.json", "conformance/fixtures/devnet/devnet-multisig-spend-01.json")
RUST_TARGET_SCHED, PIN_J0, PIN_J1, PIN_R = "clients/rust/crates/rubin-node/src/target_schedule.rs", "1f9afea05a1f2afbcea1665be57dbc516f736e02", "30c9fcb21cfba94ce3b0beeb5b834553a5588803", "fb6964b99cbeeb8a718f10058f423931f8a697c7"
J0_FIELDS = ("0100000000000000000000000000000000000000000000000000000000000000000000006f732e615e2f43337a53e9884adba7da32257d5bb5701adc7ed0bd406f2df91340e49e6900000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000101000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff0200407a10f35a0000000021018448b91b88d1a6fbb65e872b72c381b2a9f3ce286a232f56309667f639dd72790000000000000000020020b716a4b7f4c0fab665298ab9b8199b601ab9fa7e0a27f0713383f34cf37071a8000000000000", "88f8a9acdeeb902e27aa2fdcb8c46ecf818bf68dec5273ec1bcc5084e2333103", "8d48b863805b96e5fcb79ee9652cd6257ae352b2f52088af921212039f9e8aff")
J1_FIELDS = ("0100000000000000000000000000000000000000000000000000000000000000000000006f732e615e2f43337a53e9884adba7da32257d5bb5701adc7ed0bd406f2df91340e49e6900000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc53b167dd819e13c2442bde23729bfe6c09d899624ebaf7e98e0bb44466c694b00000000000000000101000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff0200407a10f35a0000000021018448b91b88d1a6fbb65e872b72c381b2a9f3ce286a232f56309667f639dd72790000000000000000020020b716a4b7f4c0fab665298ab9b8199b601ab9fa7e0a27f0713383f34cf37071a8000000000000", "a0843219272b9068c0318fd1ba86c17ce1a119c69dbeb5d9f7d1a88dfeb4c039", "f063746adc88e7f7b63edc754fc76ccc9db96f9e08f3a09697e125b453421f30")
FIPS_GOOD_DIGEST, FIPS_ROTATED_DIGEST, FIPS_SUBSET_DIGEST = "3425dd8a49b50a94b8ee9f01c9e1e1d2b6b46bf340e0d0fd3d8d45224313f094", "8dbc50bc47ef219ae93b68512c9f851b9621b43ab7e0afc7272ce5bfccf61298", "d40a9630e1fb6457f8de11ea939f20ba6f8d2389d2393e165af2def5f4f1a403"
FIPS_GOOD_LINE = f"PASS: 35 vectors (go-only, sha256={FIPS_GOOD_DIGEST})"
FIPS_CHECK_NAMES = ("fips_preflight", "go_verify_sig_smoke", "rust_verify_sig_smoke", "conformance_sig_lane")
FIPS_GO_ARGV = ("--go", "--", "python3", "conformance/runner/run_cv_bundle.py", "--go-only", "--only-gates", "CV-SIG", "CV-HTLC", "CV-HTLC-ORDERING")
_RUST_ENTRIES_CACHE: tuple[tuple[str, str, bytes], ...] | None = None
_GENESIS_FIXTURES_CACHE: tuple[bytes, bytes] | None = None
COV_CONSENSUS_ROW, COV_FIXTURE_ROW = "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus/tx.go:30.1,35.2 4 3", "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/mdbx_fixture_cgo.go:10.1,12.2 1 1"
COV_MDBX_ROW, COV_MDBX_TEST_ROW = "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/reader.go:20.1,25.2 2 1", "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/reader_test.go:20.1,25.2 2 1"
VALID_GO_COV = f"mode: set\n{COV_CONSENSUS_ROW}\n{COV_MDBX_ROW}\n"


def _pinned_action(uses: str) -> str | None:
    """Returns the text before a trailing `@` and 40 lowercase hex digits, or None without that pin."""
    match = re.fullmatch(r"(.*)@[0-9a-f]{40}", uses)
    return match.group(1) if match else None


def _load_yaml(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))
def _step_by_id(doc: dict, job: str, step_id: str) -> dict:
    return next(step for step in doc["jobs"][job]["steps"] if step.get("id") == step_id)
def _step_by_name(doc: dict, job: str, name: str) -> dict:
    return next(step for step in doc["jobs"][job]["steps"] if step.get("name") == name)
def _parse_kv_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, val in (line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines()):
        if key in out:
            raise AssertionError(f"duplicate key: {key}")
        out[key] = val
    return out
def _route_tuple(kv: dict[str, str]) -> tuple[str, str, str, str]:
    return (kv["go_only"], kv["base_sha"], kv["head_sha"], kv["event_sha"])
def _run_bash(script: str, *, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", "-c", script], cwd=cwd, env=env, capture_output=True, text=True, check=False)
def _git(repo: Path, *args: str) -> str:
    cmd = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=t@example.com", *args]
    return subprocess.run(cmd, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True).stdout.strip()
def _commit_files(repo: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(repo, "add", rel)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")
def _write_exec(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
def _parse_finite(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(tok)
    return val
def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise AssertionError("duplicate JSON key")
    return obj
def _expected_codeql_matrix() -> list[dict[str, str]]:
    return [{"language": lang, "build-mode": mode} for lang, mode in CODEQL_MATRIX]
def _parse_codeql_matrix(raw: str) -> list[dict[str, str]]:
    doc = json.loads(raw, object_pairs_hook=_unique_json_pairs, parse_constant=_parse_finite, parse_float=_parse_finite)
    if not isinstance(doc, dict) or set(doc) != {"include"} or not isinstance(doc["include"], list):
        raise AssertionError(f"unexpected CodeQL matrix payload: {doc!r}")
    return doc["include"]
def _git_blob_oid(raw: bytes) -> str:
    return subprocess.run(["git", "hash-object", "--stdin"], input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout.decode("ascii").strip()

def _derive_genesis_fixtures() -> tuple[bytes, bytes]:
    global _GENESIS_FIXTURES_CACHE
    if _GENESIS_FIXTURES_CACHE is not None:
        return _GENESIS_FIXTURES_CACHE
    base_doc = json.loads((REPO_ROOT / GENESIS_J).read_text(encoding="utf-8"), object_pairs_hook=_unique_json_pairs, parse_constant=_parse_finite, parse_float=_parse_finite)
    out = []
    for fields, pin in ((J0_FIELDS, PIN_J0), (J1_FIELDS, PIN_J1)):
        doc = json.loads(json.dumps(base_doc, allow_nan=False), object_pairs_hook=_unique_json_pairs, parse_constant=_parse_finite, parse_float=_parse_finite)
        vec = doc["vectors"][0]
        vec["block_hex"], vec["chain_id"], vec["block_hash"], vec["chainstate_after"]["tip_hash"] = fields[0], fields[1], fields[2], fields[2]
        raw = (json.dumps(doc, indent=2, allow_nan=False) + "\n").encode("utf-8")
        if _git_blob_oid(raw) != pin:
            raise AssertionError(f"derived genesis blob OID mismatch: expected {pin}")
        out.append(raw)
    _GENESIS_FIXTURES_CACHE = (out[0], out[1])
    return _GENESIS_FIXTURES_CACHE

def _tracked_rust_entries() -> tuple[tuple[str, str, bytes], ...]:
    global _RUST_ENTRIES_CACHE
    if _RUST_ENTRIES_CACHE is not None:
        return _RUST_ENTRIES_CACHE
    raw = subprocess.run(["git", "-C", str(REPO_ROOT), "ls-files", "-s", "-z", "--", "clients/rust"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    entries = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, rel_b = rec.split(b"\t", 1)
        mode, rel = meta.decode("ascii").split(" ")[0], rel_b.decode("utf-8")
        entries.append((mode, rel, (REPO_ROOT / rel).read_bytes()))
    _RUST_ENTRIES_CACHE = tuple(entries)
    return _RUST_ENTRIES_CACHE

def _bool_str(flag: bool) -> str:
    return "true" if flag else "false"

def _commit_bytes(repo: Path, files: dict[str, bytes], message: str, *, exec_paths: set[str] | None = None) -> str:
    ex = exec_paths or set()
    for rel, raw in files.items():
        path = repo / rel
        if path.is_symlink():
            path.unlink()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        if rel in ex:
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        _git(repo, "add", rel)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")

def _commit_symlink(repo: Path, rel: str, target: str, message: str) -> str:
    path = repo / rel
    if path.is_symlink() or path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    _git(repo, "add", rel)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")

def _commit_mode_change(repo: Path, rel: str, new_mode: str, message: str) -> str:
    oid = _git(repo, "rev-parse", f"HEAD:{rel}")
    _git(repo, "update-index", "--cacheinfo", f"{new_mode},{oid},{rel}")
    _git(repo, "commit", "-m", message)
    _git(repo, "checkout", "--", rel)
    return _git(repo, "rev-parse", "HEAD")

def _make_event_commit(repo: Path, base_sha: str, head_sha: str, msg: str = "pr event") -> str:
    tree = _git(repo, "rev-parse", f"{head_sha}^{{tree}}")
    ev = _git(repo, "commit-tree", tree, "-p", base_sha, "-p", head_sha, "-m", msg)
    if ev == head_sha or _git(repo, "rev-parse", f"{ev}^{{tree}}") != tree:
        raise AssertionError("event commit must differ from head with matching tree")
    return ev

def _push_route_env(td: str, before_sha: str, after_sha: str, **extra: str) -> dict[str, str]:
    return {**os.environ, "RUNNER_TEMP": td, "PYTHONDONTWRITEBYTECODE": "1", "EVENT_NAME": "push", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_REF": "refs/heads/main", "EVENT_SHA": after_sha, "PUSH_BEFORE_SHA": before_sha, "PUSH_AFTER_SHA": after_sha, "PUSH_CREATED_JSON": "false", "PUSH_DELETED_JSON": "false", "PUSH_FORCED_JSON": "false", "PR_BASE_REF": "", "PR_BASE_SHA": "", "PR_HEAD_SHA": "", "PR_HEAD_REPO": "", **extra}

def _seed_base_genesis_tree(repo: Path, j0: bytes, selector_bytes: bytes | None, extra_files: dict[str, bytes] | None, exec_paths: set[str] | None) -> str:
    files: dict[str, bytes] = {}
    execs = set(exec_paths) if exec_paths is not None else set()
    for mode, rel, raw in _tracked_rust_entries():
        files[rel] = raw
        if mode == "100755":
            execs.add(rel)
    sel_raw = SELECTOR_PATH.read_bytes() if selector_bytes is None else selector_bytes
    files.update({
        "tools/ci_test_relevance.py": sel_raw,
        "tools/ci_formal_relevance.py": FORMAL_SELECTOR_PATH.read_bytes(),
        "clients/go/go.mod": b"module example.com/go\n", "conformance/go.mod": b"module example.com/conf\n",
        GENESIS_G: b"package node\n", GENESIS_J: j0, GENESIS_V: b"def genesis := 0\n",
        GENESIS_D[0]: b'{"id":"vault0"}\n', GENESIS_D[1]: b'{"id":"htlc0"}\n', GENESIS_D[2]: b'{"id":"multi0"}\n',
        "conformance/fixtures/CV-MEMPOOL.json": b'{"gate":"CV-MEMPOOL","vectors":[]}\n',
        "README.md": b"readme\n", "tools/check_formal_coverage.py": b"print('ok')\n",
    })
    if extra_files:
        files.update(extra_files)
    base_j0 = _commit_bytes(repo, files, "base j0", exec_paths=execs)
    if (_git(repo, "rev-parse", f"{base_j0}:clients/rust"), _git(repo, "rev-parse", f"{base_j0}:{GENESIS_J}")) != (PIN_R, PIN_J0):
        raise AssertionError("disposable base tree pin mismatch")
    return base_j0

def _setup_genesis_history(td: str, *, include_origin: bool = False, selector_bytes: bytes | None = None, extra_files: dict[str, bytes] | None = None, exec_paths: set[str] | None = None) -> dict[str, object]:
    root = Path(td).resolve()
    repo, origin = root / "repo", root / "origin.git"
    _git(root, "init", "-q", str(repo))
    if include_origin:
        _git(root, "init", "--bare", "-q", str(origin))
        _git(repo, "remote", "add", "origin", str(origin))
    j0, j1 = _derive_genesis_fixtures()
    base_j0 = _seed_base_genesis_tree(repo, j0, selector_bytes, extra_files, exec_paths)
    _git(repo, "branch", "-M", "main")
    commit_g = _commit_bytes(repo, {GENESIS_G: b"package node\n// initial148\n"}, "step 1 g")
    installed_j1 = _commit_bytes(repo, {GENESIS_J: j1, GENESIS_V: b"def genesis := 1\n", GENESIS_D[0]: b'{"id":"vault1"}\n', GENESIS_D[1]: b'{"id":"htlc1"}\n', GENESIS_D[2]: b'{"id":"multi1"}\n'}, "step 2 j1")
    if _git(repo, "rev-parse", f"{installed_j1}:clients/rust") != PIN_R or _git(repo, "rev-parse", f"{installed_j1}:{GENESIS_J}") != PIN_J1:
        raise AssertionError("installed tree pin mismatch")
    readme_j1 = _commit_bytes(repo, {"README.md": b"readme\nfollow-up\n"}, "readme on j1")
    restored_j0 = _commit_bytes(repo, {GENESIS_G: b"package node\n", GENESIS_J: j0, GENESIS_V: b"def genesis := 0\n", GENESIS_D[0]: b'{"id":"vault0"}\n', GENESIS_D[1]: b'{"id":"htlc0"}\n', GENESIS_D[2]: b'{"id":"multi0"}\n'}, "restore j0")
    if include_origin:
        _git(repo, "push", "-q", "origin", "main")
    return {"repo": repo, "origin": origin, "j0": j0, "j1": j1, "base_j0": base_j0, "commit_g": commit_g, "installed_j1": installed_j1, "readme_j1": readme_j1, "restored_j0": restored_j0}

def _make_obs_python_bin(td: str) -> tuple[Path, Path]:
    obs_bin, obs_log = Path(td) / "obs_bin", Path(td) / "obs.jsonl"
    real_py = sys.executable
    lines = (
        f"#!{real_py}",
        "import json, os, pathlib, subprocess, sys",
        f"real_py, argv = {real_py!r}, sys.argv[1:]",
        'wrap_sel = os.environ.get("OBS_SEL_WRAP") == "1" and any(a in ("--go-route", "--main-push-route", "--fips-route") for a in argv)',
        'is_rel = len(argv) >= 1 and argv[0].endswith(("tools/ci_test_relevance.py", "tools/ci_formal_relevance.py"))',
        "if not (is_rel or wrap_sel):",
        "    os.execv(real_py, [real_py, *argv])",
        'out_p = pathlib.Path(os.environ.get("GITHUB_OUTPUT", "")) if os.environ.get("GITHUB_OUTPUT") else None',
        'before = out_p.read_bytes() if (out_p and out_p.exists()) else b""',
        'head_oid = subprocess.run(["git", "rev-parse", "HEAD"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False).stdout.strip()',
        'bref = os.environ.get("GITHUB_BASE_REF", "")',
        'bref_oid = subprocess.run(["git", "rev-parse", "--verify", f"origin/{bref}^{{commit}}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False).stdout.strip() if bref else ""',
        'inj_hex, inj_rc = os.environ.get("OBS_INJECT_BYTES_HEX"), os.environ.get("OBS_INJECT_RC")',
        "if inj_hex is not None:",
        "    if out_p is not None:",
        '        with out_p.open("ab") as fh:',
        "            fh.write(bytes.fromhex(inj_hex))",
        '    rc = int(inj_rc or "0")',
        "else:",
        "    rc = subprocess.run([real_py, *argv], check=False).returncode",
        'after = out_p.read_bytes() if (out_p and out_p.exists()) else b""',
        'rec = {"argv": argv, "event": os.environ.get("GITHUB_EVENT_NAME", ""), "test_base": os.environ.get("RUBIN_TEST_RELEVANCE_BASE_SHA", ""), "base_ref": bref, "head_oid": head_oid, "base_ref_oid": bref_oid, "rc": rc, "raw_hex": after[len(before):].hex()}',
        'if os.environ.get("OBS_LOG"):',
        '    with pathlib.Path(os.environ["OBS_LOG"]).open("a", encoding="utf-8") as logf:',
        '        logf.write(json.dumps(rec, allow_nan=False) + "\\n")',
        "raise SystemExit(rc)",
    )
    _write_exec(obs_bin / "python3", "\n".join(lines) + "\n")
    return obs_bin, obs_log

def _read_jsonl(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    return [json.loads(ln, object_pairs_hook=_unique_json_pairs, parse_constant=_parse_finite, parse_float=_parse_finite) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]

def _fips_dev_env_bytes() -> bytes:
    lines = (
        f"#!{sys.executable}",
        "import json, os, pathlib, sys",
        "argv = sys.argv[1:]",
        'log_path = os.environ.get("FIPS_LOG_FILE", "")',
        "if log_path:",
        '    rec = {"argv": argv, "fips_mode": os.environ.get("RUBIN_OPENSSL_FIPS_MODE", ""), "skip_guard": os.environ.get("RUBIN_OPENSSL_SKIP_FIPS_GUARD", ""), "go_only_env": os.environ.get("RUBIN_GO_ONLY", "")}',
        '    with pathlib.Path(log_path).open("a", encoding="utf-8") as fh:',
        '        fh.write(json.dumps(rec, allow_nan=False) + "\\n")',
        'joined = " ".join(argv)',
        'idx = "1" if "fips-preflight.sh" in joined else ("2" if "clients/go" in joined else ("3" if "clients/rust" in joined else "4"))',
        'print("[dev-env] enforcing FIPS-only runtime guard via fips-preflight.sh")',
        'if idx == "4":',
        '    tamper = os.environ.get("FIPS_STUB_TAMPER", "")',
        '    st_path = pathlib.Path("artifacts/fips-nightly/status.tsv")',
        "    if tamper and st_path.exists():",
        '        rows = st_path.read_text(encoding="utf-8").splitlines()',
        '        if tamper == "dup_row2":',
        "            rows[2] = rows[1]",
        '        elif tamper == "drop_row3":',
        "            rows.pop(2)",
        '        elif tamper == "swap_12":',
        "            rows[0], rows[1] = rows[1], rows[0]",
        '        elif tamper == "extra_col":',
        '            rows[2] = rows[2] + "\\tx"',
        '        elif tamper == "leading_zero":',
        '            rows[2] = rows[2].split("\\t")[0] + "\\t00"',
        '        st_path.write_text("\\n".join(rows) + "\\n", encoding="utf-8")',
        '    conf_out = os.environ.get("FIPS_STUB_CONF_OUT")',
        "    if conf_out is not None:",
        "        sys.stdout.write(conf_out)",
        '    elif "--go-only" in argv:',
        f"        print({FIPS_GOOD_LINE!r})",
        "    else:",
        '        print("PASS: 35 vectors")',
        "else:",
        '    print(f"OK: stub check {idx}")',
        'raise SystemExit(int(os.environ.get(f"FIPS_STUB_RC_{idx}", "0")))',
    )
    return ("\n".join(lines) + "\n").encode("utf-8")

def _pr_route_env(td: str, base_sha: str, event_sha: str, **extra: str) -> dict[str, str]:
    return {**os.environ, "RUNNER_TEMP": td, "PYTHONDONTWRITEBYTECODE": "1", "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_REF": "refs/pull/1/merge", "EVENT_SHA": event_sha, "PUSH_BEFORE_SHA": "", "PUSH_AFTER_SHA": "", "PUSH_CREATED_JSON": "null", "PUSH_DELETED_JSON": "null", "PUSH_FORCED_JSON": "null", "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol", **extra}
def _commit_broken_pair(repo: Path, base_sha: str, selector_src: str = "raise SystemExit(1)\n") -> tuple[str, str]:
    _git(repo, "checkout", "--detach", "-q", base_sha)
    return _commit_files(repo, {"tools/ci_test_relevance.py": selector_src}, "broken"), _commit_files(repo, {"clients/go/a.go": "package a\n// broken\n"}, "broken head")
def _setup_origin_route_repo(td: str, selector_bytes: bytes | None = None) -> tuple[Path, str, str, str, str]:
    root = Path(td).resolve()
    origin, repo = root / "origin.git", root / "repo"
    for cwd, args in ((root, ("init", "--bare", "-q", str(origin))), (root, ("init", "-q", str(repo))), (repo, ("remote", "add", "origin", str(origin)))):
        _git(cwd, *args)
    j0, _ = _derive_genesis_fixtures()
    (repo / "tools").mkdir(parents=True)
    (repo / "tools" / "ci_test_relevance.py").write_bytes(SELECTOR_PATH.read_bytes() if selector_bytes is None else selector_bytes)
    (repo / "conformance" / "fixtures").mkdir(parents=True)
    (repo / GENESIS_J).write_bytes(j0)
    _git(repo, "add", "tools/ci_test_relevance.py", GENESIS_J)
    base_sha = _commit_files(repo, {"clients/go/go.mod": "module example.com/go\n", "clients/go/a.go": "package a\n", "clients/rust/lib.rs": "pub fn x() {}\n"}, "base")
    for args in (("branch", "-M", "main"), ("checkout", "-q", "-b", "feat-go", base_sha)):
        _git(repo, *args)
    head_go = _commit_files(repo, {"clients/go/a.go": "package a\n// go\n"}, "go")
    _git(repo, "checkout", "-q", "-b", "feat-mix", base_sha)
    head_mix = _commit_files(repo, {"clients/go/a.go": "package a\n// mix\n", "clients/rust/lib.rs": "pub fn y() {}\n"}, "mix")
    _git(repo, "push", "-q", "origin", "main", "feat-go", "feat-mix")
    merge_sha = _commit_files(repo, {"README.md": "merge\n"}, "merge")
    _git(repo, "checkout", "--detach", "-q", merge_sha)
    return repo, base_sha, head_go, head_mix, merge_sha
def _ndjson_passes(names: tuple[str, ...]) -> str:
    return "\n".join(json.dumps({"Action": "pass", "Test": name}, separators=(",", ":"), allow_nan=False) for name in names) + "\n"
def _go_bench_lines(names: tuple[str, ...], ns: float = 100.0) -> str:
    return "\n".join(f"{name}-8 1 {ns:.1f} ns/op 10 B/op 1 allocs/op" for name in names)
def _outcome(active: bool) -> str:
    return "success" if active else "skipped"
def _step_outcomes(names: tuple[str, ...], active: bool) -> dict[str, str]:
    return dict.fromkeys(names, _outcome(active))
def _default_test_steps(go_only: bool, run_test: bool, relay_trusted: bool) -> tuple[dict[str, str], dict[str, str]]:
    steps = {"test_gate": "success", "strict_json": "success"}
    steps.update(_step_outcomes(("relay_key", "relay_checkout", "relay_sha256"), run_test and relay_trusted))
    steps.update(_step_outcomes(TEST_COMMON_STEPS, run_test))
    steps.update(_step_outcomes(TEST_DUAL_STEPS, run_test and not go_only))
    steps.update(_step_outcomes(TEST_GO_STEPS, run_test and go_only))
    return steps, {"run_test": _bool_str(run_test), "relay_trusted": _bool_str(relay_trusted)}
def _default_go_race_steps(go_only: bool) -> tuple[dict[str, str], dict[str, str]]:
    steps = {"openssl_pq": "success", "setup_go": "success", "node_race": "success", "mdbx_list": _outcome(go_only), "mdbx_race": "success"}
    extra = {"mdbx_has_all_required": "true" if go_only else "", "mdbx_missing_tests": "", "mdbx_discovered_tests": ",".join(MDBX_REQUIRED) if go_only else ""}
    return steps, extra
def _default_steps(job: str, *, go_only: bool, run_formal: bool, run_test: bool, relay_trusted: bool, cargo_hit: bool, full_security: bool | None = None, run_formal_job: bool | None = None, run_refinement_job: bool | None = None) -> tuple[dict[str, str], dict[str, str]]:
    sec_full = (not go_only) if full_security is None else full_security
    rf_job = run_formal if run_formal_job is None else run_formal_job
    rr_job = run_formal if run_refinement_job is None else run_refinement_job
    sec_hit = "true" if (sec_full and cargo_hit) else ""
    table = {
        "policy": (dict.fromkeys(POLICY_STEPS, "success"), {}),
        "security_ai": ({"setup_go": "success", "install_semgrep": "success", "install_go_tools": "success", "precheck": "success", "rust_toolchain": _outcome(sec_full), "cache_cargo_audit": _outcome(sec_full), "install_cargo_audit": _outcome(sec_full and not cargo_hit)}, {"cache_cargo_audit_hit": sec_hit}),
        "formal": ({"formal_gate": "success", **_step_outcomes(FORMAL_STEPS, rf_job)}, {"run_formal": _bool_str(rf_job)}),
        "formal_refinement": ({"formal_gate": "success", **_step_outcomes(REFINEMENT_STEPS, rr_job)}, {"run_formal": _bool_str(rr_job)}),
        "conformance_fixtures_drift": ({"openssl_pq": "success", "setup_go": "success", "drift": "success"}, {}),
        "go_race_node": _default_go_race_steps(go_only),
        "test": _default_test_steps(go_only, run_test, relay_trusted),
    }
    return table[job]
def _produce_summary(doc: dict, job: str, repo: Path, meta: dict[str, str], steps: dict[str, str], extra: dict[str, str]) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "github.out"
        proc = _run_bash(_step_by_id(doc, job, "summary")["run"], cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out), "JOB_NAME": job, **meta, **{f"RUBIN_STEP_{k}": v for k, v in steps.items()}, **{f"RUBIN_EXTRA_{k}": v for k, v in extra.items()}})
        if proc.returncode != 0:
            raise AssertionError(f"summary step failed for {job}: {proc.stderr}")
        kv = _parse_kv_output(out)
        if job == "policy" and kv.get("run_attempt") != meta["RUN_ATTEMPT"]:
            raise AssertionError(f"policy run_attempt={kv.get('run_attempt')!r} != {meta['RUN_ATTEMPT']!r}")
        return kv
def _default_full_security(go_only: bool, event_name: str, installed: bool, override: bool | None) -> bool:
    if override is not None:
        return override
    return (not go_only) or (event_name == "push") or installed
def _validator_event_env(meta: dict[str, str], *, event_name: str, event_before: str, pr_base_sha: str | None, pr_head_sha: str | None, expected_event_sha: str | None) -> dict[str, str]:
    is_pr = event_name == "pull_request"
    ev_sha = meta["EVENT_SHA"] if expected_event_sha is None else expected_event_sha
    base_pr = (meta["BASE_SHA"] if is_pr else "") if pr_base_sha is None else pr_base_sha
    head_pr = (meta["HEAD_SHA"] if is_pr else "") if pr_head_sha is None else pr_head_sha
    return {"EXPECTED_RUN_ID": meta["RUN_ID"], "EXPECTED_RUN_ATTEMPT": meta["RUN_ATTEMPT"], "EXPECTED_EVENT_NAME": event_name, "EXPECTED_EVENT_SHA": ev_sha, "EXPECTED_EVENT_BEFORE": event_before, "EXPECTED_PR_BASE_SHA": base_pr, "EXPECTED_PR_HEAD_SHA": head_pr}
def _build_validator_env(doc: dict, repo: Path, meta: dict[str, str], *, go_only: bool, run_formal: bool = True, run_formal_job: bool | None = None, run_refinement_job: bool | None = None, run_test: bool = True, relay_trusted: bool = True, cargo_hit: bool = False, event_name: str = "pull_request", genesis_changed: bool = False, installed: bool = False, full_security: bool | None = None, event_before: str = "", pr_base_sha: str | None = None, pr_head_sha: str | None = None, expected_event_sha: str | None = None, step_overrides: dict[str, dict[str, str]] | None = None, extra_overrides: dict[str, dict[str, str]] | None = None) -> dict[str, str]:
    rf_f = run_formal if run_formal_job is None else run_formal_job
    rf_r = run_formal if run_refinement_job is None else run_refinement_job
    sec_full = _default_full_security(go_only, event_name, installed, full_security)
    ev_env = _validator_event_env(meta, event_name=event_name, event_before=event_before, pr_base_sha=pr_base_sha, pr_head_sha=pr_head_sha, expected_event_sha=expected_event_sha)
    val_env = {**os.environ, **ev_env, "POLICY_GO_ONLY": meta["GO_ONLY"], "POLICY_BASE_SHA": meta["BASE_SHA"], "POLICY_HEAD_SHA": meta["HEAD_SHA"], "POLICY_EVENT_SHA": meta["EVENT_SHA"], "POLICY_GENESIS_CHANGED": _bool_str(genesis_changed), "POLICY_INSTALLED": _bool_str(installed), "OUTPUT_formal_run_formal": _bool_str(rf_f), "OUTPUT_formal_refinement_run_formal": _bool_str(rf_r), "OUTPUT_test_run_test": _bool_str(run_test)}
    step_ov, extra_ov = (step_overrides or {}), (extra_overrides or {})
    for job in SEVEN_JOBS:
        steps, extra = _default_steps(job, go_only=go_only, run_formal=run_formal, run_formal_job=rf_f, run_refinement_job=rf_r, run_test=run_test, relay_trusted=relay_trusted, cargo_hit=cargo_hit, full_security=sec_full)
        steps.update(step_ov.get(job, {}))
        extra.update(extra_ov.get(job, {}))
        val_env[f"RESULT_{job}"] = "success"
        val_env[f"SUMMARY_{job}"] = _produce_summary(doc, job, repo, meta, steps, extra)["summary"]
    return val_env


@_NEED_YAML
class GoCiCutoverWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = _load_yaml(CI_WORKFLOW)
        cls.cov_doc = _load_yaml(COVERAGE_WORKFLOW)
        cls.fips_doc = _load_yaml(FIPS_WORKFLOW)
        cls.codeql_doc = _load_yaml(CODEQL_WORKFLOW)
        cls.depsub_doc = _load_yaml(DEPSUB_WORKFLOW)
        cls.perf_doc = _load_yaml(PERF_WORKFLOW)
        cls.validator_script = _step_by_name(cls.doc, "validator", "Enforce validator-gate dependencies")["run"]
        cls.policy_route_script = _step_by_id(cls.doc, "policy", "go_route")["run"]
        cls.cov_route_script = _step_by_id(cls.cov_doc, "coverage", "go_route")["run"]
        cls.fips_script = _step_by_name(cls.fips_doc, "fips-only-smoke", "Run FIPS-only smoke and conformance lane")["run"]

    def _make_meta_and_repo(self, td: str, *, go_only: bool) -> tuple[Path, dict[str, str], str, str]:
        repo = Path(td) / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        base_sha = _commit_files(repo, {"clients/go/go.mod": "module example.com/go\n", "clients/go/a.go": "package a\n"}, "base")
        head_sha = _commit_files(repo, {"clients/go/a.go": "package a\n// change\n"}, "head")
        event_sha = _commit_files(repo, {"README.md": "merge\n"}, "merge")
        _git(repo, "checkout", "--detach", head_sha if go_only else event_sha)
        meta = {"GO_ONLY": "true" if go_only else "false", "BASE_SHA": base_sha, "HEAD_SHA": head_sha, "EVENT_SHA": event_sha, "RUN_ID": "49558938012", "RUN_ATTEMPT": "2"}
        return repo, meta, head_sha, event_sha

    def test_ci_workflow_bindings_and_outcome_wiring(self) -> None:
        checkout_ref = "${{ needs.policy.outputs.go_only == 'true' && needs.policy.outputs.head_sha || '' }}"
        self.assertEqual((self.doc["jobs"]["validator"]["needs"], [self.doc["jobs"][j]["steps"][0]["with"]["ref"] for j in SEVEN_JOBS[1:]]), (list(SEVEN_JOBS), [checkout_ref] * 6))
        relay_expr = "${{ github.repository == '2tbmz9y2xt-lang/rubin-protocol' && github.actor == '2tbmz9y2xt-lang' && github.triggering_actor == '2tbmz9y2xt-lang' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.user.login == '2tbmz9y2xt-lang')) }}"
        job_specs = {"policy": ({"go_only": "${{ steps.go_route.outputs.go_only }}", "base_sha": "${{ steps.go_route.outputs.base_sha }}", "head_sha": "${{ steps.go_route.outputs.head_sha }}", "event_sha": "${{ steps.go_route.outputs.event_sha }}", "genesis_changed": "${{ steps.go_route.outputs.genesis_changed }}", "installed": "${{ steps.go_route.outputs.installed }}", "run_attempt": "${{ steps.summary.outputs.run_attempt }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in POLICY_STEPS}, {}), "security_ai": ({"summary": "${{ steps.summary.outputs.summary }}"}, {**{s: s for s in ("setup_go", "rust_toolchain", "install_semgrep", "install_go_tools", "install_cargo_audit", "precheck")}, "cache_cargo_audit": "cache-cargo-audit-sec"}, {"cache_cargo_audit_hit": "${{ steps.cache-cargo-audit-sec.outputs.cache-hit }}"}), "formal": ({"run_formal": "${{ steps.formal_gate.outputs.run_formal }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("formal_gate",) + FORMAL_STEPS}, {"run_formal": "${{ steps.formal_gate.outputs.run_formal }}"}), "test": ({"run_test": "${{ steps.test_gate.outputs.run_test }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("test_gate", "strict_json", "relay_key", "relay_checkout", "relay_sha256") + TEST_COMMON_STEPS + TEST_DUAL_STEPS + TEST_GO_STEPS}, {"run_test": "${{ steps.test_gate.outputs.run_test }}", "relay_trusted": relay_expr}), "formal_refinement": ({"run_formal": "${{ steps.formal_gate.outputs.run_formal }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("formal_gate",) + REFINEMENT_STEPS}, {"run_formal": "${{ steps.formal_gate.outputs.run_formal }}"}), "conformance_fixtures_drift": ({"summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("openssl_pq", "setup_go", "drift")}, {}), "go_race_node": ({"summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("openssl_pq", "setup_go", "node_race", "mdbx_list", "mdbx_race")}, {"mdbx_has_all_required": "${{ steps.mdbx_list.outputs.has_all_required }}", "mdbx_missing_tests": "${{ steps.mdbx_list.outputs.missing_tests }}", "mdbx_discovered_tests": "${{ steps.mdbx_list.outputs.discovered_tests }}"})}
        for job, (want_out, step_map, extras) in job_specs.items():
            summary, src = _step_by_id(self.doc, job, "summary"), ("steps.go_route.outputs" if job == "policy" else "needs.policy.outputs")
            want_env = {"JOB_NAME": job, "GO_ONLY": f"${{{{ {src}.go_only }}}}", "BASE_SHA": f"${{{{ {src}.base_sha }}}}", "HEAD_SHA": f"${{{{ {src}.head_sha }}}}", "EVENT_SHA": f"${{{{ {src}.event_sha }}}}", "RUN_ID": "${{ github.run_id }}", "RUN_ATTEMPT": "${{ github.run_attempt }}", **{f"RUBIN_STEP_{k}": f"${{{{ steps.{sid}.outcome }}}}" for k, sid in step_map.items()}, **{f"RUBIN_EXTRA_{k}": v for k, v in extras.items()}}
            self.assertEqual((self.doc["jobs"][job]["outputs"], summary.get("if"), summary["env"]), (want_out, "always()", want_env))
        mdbx_race = _step_by_id(self.doc, "go_race_node", "mdbx_race")
        val_env = {"EXPECTED_RUN_ID": "${{ github.run_id }}", "EXPECTED_RUN_ATTEMPT": "${{ github.run_attempt }}", "EXPECTED_EVENT_NAME": "${{ github.event_name }}", "EXPECTED_EVENT_SHA": "${{ github.sha }}", "EXPECTED_EVENT_BEFORE": "${{ github.event.before }}", "EXPECTED_PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}", "EXPECTED_PR_HEAD_SHA": "${{ github.event.pull_request.head.sha }}", "POLICY_GO_ONLY": "${{ needs.policy.outputs.go_only }}", "POLICY_BASE_SHA": "${{ needs.policy.outputs.base_sha }}", "POLICY_HEAD_SHA": "${{ needs.policy.outputs.head_sha }}", "POLICY_EVENT_SHA": "${{ needs.policy.outputs.event_sha }}", "POLICY_GENESIS_CHANGED": "${{ needs.policy.outputs.genesis_changed }}", "POLICY_INSTALLED": "${{ needs.policy.outputs.installed }}", "OUTPUT_formal_run_formal": "${{ needs.formal.outputs.run_formal }}", "OUTPUT_formal_refinement_run_formal": "${{ needs.formal_refinement.outputs.run_formal }}", "OUTPUT_test_run_test": "${{ needs.test.outputs.run_test }}", **{f"RESULT_{j}": f"${{{{ needs.{j}.result }}}}" for j in SEVEN_JOBS}, **{f"SUMMARY_{j}": f"${{{{ needs.{j}.outputs.summary }}}}" for j in SEVEN_JOBS}}
        sec_full_if = "needs.policy.outputs.go_only != 'true' || github.event_name == 'push' || needs.policy.outputs.installed == 'true'"
        self.assertEqual((mdbx_race.get("if"), mdbx_race["env"], _step_by_name(self.doc, "validator", "Enforce validator-gate dependencies")["env"]), ("needs.policy.outputs.go_only != 'true' || steps.mdbx_list.outputs.has_all_required == 'true'", {"GO_ONLY": "${{ needs.policy.outputs.go_only }}", "DISCOVERED_TESTS": "${{ steps.mdbx_list.outputs.discovered_tests }}"}, val_env))
        self.assertEqual((_step_by_id(self.doc, "security_ai", "rust_toolchain").get("if"), _step_by_id(self.doc, "security_ai", "cache-cargo-audit-sec").get("if"), _step_by_id(self.doc, "security_ai", "install_cargo_audit").get("if"), _step_by_id(self.doc, "go_race_node", "mdbx_list").get("if"), self.doc["jobs"]["validator"].get("if"), "--go-only" in _step_by_id(self.doc, "test", "go_cv_full")["run"], "--only-gates CV-PV-CACHE CV-PV-CURSOR CV-PV-DA CV-PV-DAG CV-PV-ERR CV-PV-MIXED CV-PV-STRESS" in _step_by_id(self.doc, "test", "go_cv_pv")["run"], "scripts/ci/run_fuzz_stage2.sh --check-inventory" in _step_by_id(self.doc, "test", "go_fuzz_inventory")["run"], "-tags=rubin_mdbx_fixture" in _step_by_id(self.doc, "test", "go_mdbx_fixture")["run"]), (sec_full_if, sec_full_if, f"({sec_full_if}) && steps.cache-cargo-audit-sec.outputs.cache-hit != 'true'", "needs.policy.outputs.go_only == 'true'", "${{ always() }}", True, True, True, True))
        routed = (("policy", "consensus_openssl"), ("security_ai", "precheck"), ("test", "fips_preflight"), ("test", "mldsa_smoke"), ("test", "go_tests"), ("test", "conformance_go_tests"), ("test", "node_parity"), ("go_race_node", "node_race"), ("conformance_fixtures_drift", "drift"))
        self.assertEqual((_step_by_id(self.doc, "policy", "go_route")["env"], _step_by_id(self.doc, "security_ai", "precheck")["env"], _step_by_id(self.doc, "policy", "consensus_openssl")["env"]["GO_ROUTE_BASE_SHA"], [_step_by_id(self.doc, j, s)["env"]["GO_ONLY"] for j, s in routed]), (PUSH_ROUTE_ENV, {"GO_ONLY": "${{ needs.policy.outputs.go_only }}", "INSTALLED": "${{ needs.policy.outputs.installed }}", "EVENT_NAME": "${{ github.event_name }}"}, "${{ steps.go_route.outputs.base_sha }}", ["${{ steps.go_route.outputs.go_only }}" if j == "policy" else "${{ needs.policy.outputs.go_only }}" for j, _ in routed]))

    def test_validator_accepts_go_only_and_dual_runs_from_producer_summaries(self) -> None:
        scenarios = ((True, True, True, True, False, False), (True, False, True, False, False, False), (False, True, True, True, False, False), (False, False, True, False, True, False), (False, False, False, False, True, False), (False, True, True, True, False, True))
        for go_only, run_formal, run_test, relay_trusted, cargo_hit, is_push in scenarios:
            with self.subTest(go_only=go_only, run_formal=run_formal, run_test=run_test, cargo_hit=cargo_hit, is_push=is_push), tempfile.TemporaryDirectory() as td:
                repo, meta, _, event_sha = self._make_meta_and_repo(td, go_only=go_only)
                if is_push:
                    meta = {**meta, "BASE_SHA": "", "HEAD_SHA": event_sha}
                proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=go_only, run_formal=run_formal, run_test=run_test, relay_trusted=relay_trusted, cargo_hit=cargo_hit, event_name="push" if is_push else "pull_request"))
                self.assertEqual((proc.returncode, "validator gate passed" in proc.stdout), (0, True), proc.stderr)
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, event_sha = self._make_meta_and_repo(td, go_only=False)
            meta_push = {**meta, "BASE_SHA": "", "HEAD_SHA": event_sha}
            rej = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta_push, go_only=False, run_formal=False, run_test=True, relay_trusted=True, cargo_hit=False, event_name="push"))
            self.assertEqual((rej.returncode, "formal: mandatory run_formal=true" in rej.stderr, "formal_refinement: mandatory run_formal=true" in rej.stderr), (1, True, True), rej.stderr)

    def test_validator_blocks_missing_job_stale_attempt_checkout_drift_and_contradictions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, meta, head_sha, event_sha = self._make_meta_and_repo(td, go_only=True)
            base_env = _build_validator_env(self.doc, repo, meta, go_only=True)
            for bad_job, bad_res in (("go_race_node", ""), ("test", "failure"), ("go_race_node", "cancelled")):
                proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, f"RESULT_{bad_job}": bad_res})
                self.assertEqual((proc.returncode, f"{bad_job}: job result={bad_res!r}" in proc.stderr, "missing job summary" in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False, False))
            for sjob, sraw, want_err in (("go_race_node", "", "go_race_node: missing job summary"), ("test", "{broken", "invalid summary JSON"), ("test", '{"a":NaN}', "invalid summary JSON"), ("test", '{"a":1e309}', "invalid summary JSON"), ("test", '{"k":1,"k":2,"steps":{}}', "invalid summary JSON"), ("test", "[]", "malformed summary structure"), ("test", "{}", "malformed summary structure"), ("test", '{"steps":[]}', "malformed summary structure")):
                proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, f"SUMMARY_{sjob}": sraw})
                self.assertEqual((proc.returncode, want_err in proc.stderr, "job result=" in proc.stderr), (1, True, False))
            stale_steps, stale_extra = _default_steps("test", go_only=True, run_formal=True, run_test=True, relay_trusted=True, cargo_hit=False)
            for mkey, mval, label in (("RUN_ATTEMPT", "1", "run_attempt"), ("RUN_ID", "999", "run_id"), ("GO_ONLY", "false", "go_only"), ("BASE_SHA", "b" * 40, "base_sha"), ("HEAD_SHA", "c" * 40, "head_sha"), ("EVENT_SHA", "d" * 40, "event_sha")):
                proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, "SUMMARY_test": _produce_summary(self.doc, "test", repo, {**meta, mkey: mval}, stale_steps, stale_extra)["summary"]})
                self.assertEqual((proc.returncode, label in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))
            proc_j = _run_bash(self.validator_script, cwd=repo, env={**base_env, "SUMMARY_test": _produce_summary(self.doc, "policy", repo, meta, stale_steps, stale_extra)["summary"]})
            _git(repo, "checkout", "--detach", event_sha)
            proc_c = _run_bash(self.validator_script, cwd=repo, env={**base_env, "SUMMARY_test": _produce_summary(self.doc, "test", repo, meta, stale_steps, stale_extra)["summary"]})
            self.assertEqual((proc_j.returncode, "job" in proc_j.stderr, "actual_checkout" in proc_j.stderr, proc_c.returncode, "actual_checkout" in proc_c.stderr), (1, True, False, 1, True))
            _git(repo, "checkout", "--detach", head_sha)
            for env_ov, needle in (({"POLICY_GO_ONLY": "maybe"}, "go_only"), ({"POLICY_BASE_SHA": "bad"}, "base_sha"), ({"OUTPUT_formal_run_formal": "false"}, "run_formal"), ({"OUTPUT_formal_refinement_run_formal": "false"}, "run_formal"), ({"OUTPUT_test_run_test": "false"}, "run_test")):
                proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, **env_ov})
                self.assertEqual((proc.returncode, needle in proc.stderr), (1, True))
            extra_bads = (*(({**_build_validator_env(self.doc, repo, meta, go_only=True, extra_overrides={fj: {"run_formal": ""}}), f"OUTPUT_{fj}_run_formal": ""}, "run_formal") for fj in ("formal", "formal_refinement")), (_build_validator_env(self.doc, repo, meta, go_only=True, run_test=False), "run_test"), (_build_validator_env(self.doc, repo, meta, go_only=True, step_overrides={"security_ai": {"cache_cargo_audit": "success"}}), "cache_cargo_audit"), (_build_validator_env(self.doc, repo, meta, go_only=True, extra_overrides={"go_race_node": {"mdbx_discovered_tests": ",".join(MDBX_REQUIRED[:-1])}}), "incomplete MDBX discovery"), (_build_validator_env(self.doc, repo, meta, go_only=True, step_overrides={"policy": {"go_route": "unknown"}}), "invalid outcome"))
            for bad_env, needle in extra_bads:
                proc = _run_bash(self.validator_script, cwd=repo, env=bad_env)
                self.assertEqual((proc.returncode, needle in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))

    def _val_step_err(self, repo: Path, meta: dict[str, str], base_env: dict[str, str], job: str, step: str, outcome: str, *, go_only: bool, run_formal: bool = True, relay_trusted: bool = True, cargo_hit: bool = False) -> subprocess.CompletedProcess[str]:
        steps, extra = _default_steps(job, go_only=go_only, run_formal=run_formal, run_test=True, relay_trusted=relay_trusted, cargo_hit=cargo_hit)
        return _run_bash(self.validator_script, cwd=repo, env={**base_env, f"SUMMARY_{job}": _produce_summary(self.doc, job, repo, meta, {**steps, step: outcome}, extra)["summary"]})

    def test_validator_rejects_consistent_invalid_metadata_and_empty_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, event_sha = self._make_meta_and_repo(td, go_only=True)
            for mkey, mval, needle in (("RUN_ID", "", "invalid run metadata"), ("RUN_ATTEMPT", "abc", "invalid run metadata"), ("BASE_SHA", "bad", "policy: invalid base_sha="), ("EVENT_SHA", "bad", "policy: invalid head_sha=")):
                proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, mkey: mval}, go_only=True))
                self.assertEqual((proc.returncode, needle in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))
            _git(repo, "checkout", "--detach", event_sha)
            meta_dual = {**meta, "GO_ONLY": "false"}
            dual_bads = (*((_build_validator_env(self.doc, repo, {**meta_dual, k: v}, go_only=False), n) for k, v, n in (("GO_ONLY", "maybe", "policy: invalid go_only="), ("GO_ONLY", "", "policy: invalid go_only="), ("HEAD_SHA", "bad", "policy: invalid head_sha="))), ({**_build_validator_env(self.doc, repo, meta_dual, go_only=False, run_test=False, extra_overrides={"test": {"run_test": ""}}), "OUTPUT_test_run_test": ""}, "test: invalid run_test=''"), (_build_validator_env(self.doc, repo, meta_dual, go_only=False, extra_overrides={"test": {"relay_trusted": ""}}), "test: invalid relay_trusted=''"))
            for bad_env, needle in dual_bads:
                proc = _run_bash(self.validator_script, cwd=repo, env=bad_env)
                self.assertEqual((proc.returncode, needle in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))

    def test_validator_rejects_single_step_failure_or_skip_across_producers(self) -> None:
        targets = (("policy", POLICY_STEPS), ("security_ai", ("setup_go", "install_semgrep", "install_go_tools", "precheck")), ("formal", ("formal_gate",) + FORMAL_STEPS), ("formal_refinement", ("formal_gate",) + REFINEMENT_STEPS), ("conformance_fixtures_drift", ("openssl_pq", "setup_go", "drift")), ("go_race_node", ("openssl_pq", "setup_go", "node_race", "mdbx_list", "mdbx_race")), ("test", ("test_gate", "strict_json", "relay_key", "relay_checkout", "relay_sha256") + TEST_COMMON_STEPS + TEST_GO_STEPS))
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, _ = self._make_meta_and_repo(td, go_only=True)
            base_env, inapp_env = _build_validator_env(self.doc, repo, meta, go_only=True), _build_validator_env(self.doc, repo, meta, go_only=True, run_formal=False, run_test=True, relay_trusted=False)
            for job, step_names in targets:
                for step_name in step_names:
                    for bad_outcome in ("failure", "skipped"):
                        with self.subTest(job=job, step=step_name, outcome=bad_outcome):
                            proc = self._val_step_err(repo, meta, base_env, job, step_name, bad_outcome, go_only=True)
                            self.assertEqual((proc.returncode, step_name in proc.stderr), (1, True), f"{job}:{step_name}={bad_outcome}")
            for job, step_name, bad_outcome in (("test", "rust_tests", "success"), ("test", "rust_tests", "failure"), ("test", "relay_key", "failure"), ("formal", "lean_checks", "failure"), ("formal_refinement", "go_trace", "failure")):
                with self.subTest(inapplicable=job, step=step_name, outcome=bad_outcome):
                    proc = self._val_step_err(repo, meta, inapp_env, job, step_name, bad_outcome, go_only=True, run_formal=False, relay_trusted=False)
                    self.assertEqual((proc.returncode, step_name in proc.stderr, "expected 'skipped'" in proc.stderr), (1, True, True), proc.stderr)

    def test_validator_rejects_dual_missing_rust_or_uncached_audit_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, _ = self._make_meta_and_repo(td, go_only=False)
            base_env = _build_validator_env(self.doc, repo, meta, go_only=False, cargo_hit=False)
            for job, step_names in (("test", TEST_DUAL_STEPS), ("security_ai", ("rust_toolchain", "cache_cargo_audit", "install_cargo_audit"))):
                for step in step_names:
                    for bad_outcome in ("skipped", "failure"):
                        with self.subTest(job=job, step=step, outcome=bad_outcome):
                            proc = self._val_step_err(repo, meta, base_env, job, step, bad_outcome, go_only=False)
                            self.assertEqual((proc.returncode, step in proc.stderr), (1, True), f"{job}:{step}={bad_outcome}")
            for job, step in (("test", "go_cv_full"), ("go_race_node", "mdbx_list")):
                with self.subTest(inapplicable=job, step=step):
                    proc = self._val_step_err(repo, meta, base_env, job, step, "success", go_only=False)
                    self.assertEqual((proc.returncode, step in proc.stderr, "expected 'skipped'" in proc.stderr), (1, True, True), proc.stderr)

    def test_mdbx_discovery_and_omission_blocking(self) -> None:
        list_script, pkg_footer = _step_by_id(self.doc, "go_race_node", "mdbx_list")["run"], "ok  \tgithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx\t0.01s\n"
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, _ = self._make_meta_and_repo(td, go_only=True)
            argv_log, out_ok, kv_v1, ten_tests = Path(td) / "argv.log", Path(td) / "list_ok.out", {}, MDBX_REQUIRED + ("TestTreeRootReadExtra", "TestTreeRootReadΩ", "TestTreeRootRead_Extra_2")
            _write_exec(repo / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "DEV_ENV|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{RUBIN_P2P_INTEROP:-UNSET}}" "$*" >> "{argv_log}"\nprintf "%s" "${{STUB_OUT:-}}"\nexit "${{STUB_RC:-0}}"\n')
            argv_log.write_text("", encoding="utf-8")
            self.assertEqual((_run_bash(list_script, cwd=repo, env={**os.environ, "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1", "GITHUB_OUTPUT": str(out_ok), "STUB_OUT": "\n".join(ten_tests) + "\n" + pkg_footer}).returncode, (kv_ok := _parse_kv_output(out_ok))["has_all_required"], kv_ok["discovered_tests"], argv_log.read_text(encoding="utf-8").splitlines()), (0, "true", ",".join(sorted(ten_tests)), ["DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -count=1 -race -run ^$ -list ^TestTreeRootRead ./internal/mdbx"]))
            for idx, omitted in enumerate(MDBX_REQUIRED):
                with self.subTest(omitted=omitted):
                    out_m, subset = Path(td) / f"miss_{idx}.out", tuple(n for n in MDBX_REQUIRED if n != omitted) + ("TestTreeRootReadExtra",)
                    self.assertEqual(_run_bash(list_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out_m), "STUB_OUT": "\n".join(subset) + "\n" + pkg_footer}).returncode, 0)
                    kv_m = _parse_kv_output(out_m)
                    self.assertEqual((kv_m["has_all_required"], kv_m["missing_tests"]), ("false", omitted))
                    if omitted == "TestTreeRootReadV1":
                        kv_v1 = kv_m
            val_proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, step_overrides={"go_race_node": {"mdbx_race": "skipped"}}, extra_overrides={"go_race_node": {"mdbx_has_all_required": kv_v1["has_all_required"], "mdbx_missing_tests": kv_v1["missing_tests"], "mdbx_discovered_tests": kv_v1["discovered_tests"]}}))
            self.assertEqual((val_proc.returncode, "mdbx_race" in val_proc.stderr, "TestTreeRootReadV1" in val_proc.stderr), (1, True, True))
            for has_req, miss_val in (("false", ""), ("", ""), ("true", "TestTreeRootReadV1")):
                with self.subTest(mdbx_has_all_required=has_req, mdbx_missing_tests=miss_val):
                    proc_iso = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, step_overrides={"go_race_node": {"mdbx_race": "success"}}, extra_overrides={"go_race_node": {"mdbx_has_all_required": has_req, "mdbx_missing_tests": miss_val, "mdbx_discovered_tests": ",".join(MDBX_REQUIRED)}}))
                    self.assertEqual((proc_iso.returncode, "missing required MDBX tests" in proc_iso.stderr), (1, True), proc_iso.stderr)
            for idx, (bad_stub, bad_rc, needle) in enumerate((("", "0", "empty or incomplete"), (pkg_footer, "0", "empty or incomplete"), ("\n".join(ten_tests) + "\n", "0", "missing package footer"), ("TestTreeRootReadV1\nok  \tother/pkg\t0.01s\n", "0", "missing package footer"), ("TestTreeRootReadV1\nTestTreeRootReadV1\n" + pkg_footer, "0", "invalid or duplicate entry"), ("garbage\n" + pkg_footer, "0", "invalid or duplicate entry"), ("TestTreeRootRead-bad\n" + pkg_footer, "0", "invalid or duplicate entry"), ("TestTreeRootRead/sub\n" + pkg_footer, "0", "invalid or duplicate entry"), ("", "1", ""))):
                with self.subTest(bad_list=idx):
                    bad_out = Path(td) / f"bad_{idx}.out"
                    proc = _run_bash(list_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(bad_out), "STUB_OUT": bad_stub, "STUB_RC": bad_rc})
                    self.assertEqual((proc.returncode != 0, needle in proc.stderr, bad_out.exists()), (True, True, False))

    def _check_one_ndjson_verifier(self, ws: Path, argv_log: Path, script: str, base_e: dict[str, str], full_set: tuple[str, ...], expected: str) -> None:
        argv_log.write_text("", encoding="utf-8")
        prefix = _ndjson_passes(full_set)
        rc_ok, got_argv = _run_bash(script, cwd=ws, env={**base_e, "STUB_OUT": prefix}).returncode, argv_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual((rc_ok, got_argv, _run_bash(script, cwd=ws, env={**base_e, "STUB_OUT": prefix, "STUB_RC": "1"}).returncode), (0, [expected], 1))
        bad_streams = (
            *((f"omit:{o}", _ndjson_passes(tuple(n for n in full_set if n != o)), True, o) for o in full_set),
            *((f"act:{a}", prefix + json.dumps({"Action": a, "Test": f"{full_set[0]}/sub"}, separators=(",", ":"), allow_nan=False) + "\n", True, f"action={a}") for a in ("skip", "fail")),
            ("json:0", "", False, "empty go test -json output"),
            ("json:1", prefix + '{"Action":"fail","Test":"' + full_set[0] + '"\n', False, "JSONDecodeError"),
            ("json:2", prefix + '{"Action":"output","Elapsed":NaN}\n', False, "ValueError: NaN"),
            ("json:3", prefix + '{"Action":"output","Elapsed":1e309}\n', False, "ValueError: 1e309"),
            ("json:4", prefix + "[]\n", False, "non-object JSON event"),
        )
        for label, bad_stream, exact_one, needle in bad_streams:
            with self.subTest(case=label):
                proc = _run_bash(script, cwd=ws, env={**base_e, "STUB_OUT": bad_stream})
                self.assertEqual((proc.returncode == 1 if exact_one else proc.returncode != 0, needle in proc.stderr), (True, True))

    def test_ndjson_verifiers_enforce_named_passes(self) -> None:
        race_script, node_script, fixture_script = (_step_by_id(self.doc, "go_race_node", "mdbx_race")["run"], _step_by_id(self.doc, "go_race_node", "node_race")["run"], _step_by_id(self.doc, "test", "go_mdbx_fixture")["run"])
        ten_tests = MDBX_REQUIRED + ("TestTreeRootReadExtra", "TestTreeRootRead_Extra_2")
        with tempfile.TemporaryDirectory() as td:
            ws, argv_log = Path(td) / "ws", Path(td) / "argv.log"
            _write_exec(ws / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "DEV_ENV|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{RUBIN_P2P_INTEROP:-UNSET}}" "$*" >> "{argv_log}"\nprintf "%s" "${{STUB_OUT:-}}"\nexit "${{STUB_RC:-0}}"\n')
            step_env = {**os.environ, "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1"}
            verifiers = (("mdbx_race", race_script, {**step_env, "GO_ONLY": "true", "DISCOVERED_TESTS": ",".join(ten_tests)}, ten_tests, "DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -json -race ./internal/mdbx -run ^TestTreeRootRead -count=1"), ("go_mdbx_fixture", fixture_script, step_env, MDBX_TAGGED, "DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -tags=rubin_mdbx_fixture -count=1 -json ./internal/mdbx -run ^TestTreeRootRead"), ("node_race", node_script, {**step_env, "GO_ONLY": "true"}, NODE_RACE_REQUIRED, f"DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -json -race ./node -run ^Test({'|'.join(n[4:] for n in NODE_RACE_REQUIRED)})$ -count=1"))
            for vname, script, base_e, full_set, expected in verifiers:
                with self.subTest(verifier=vname):
                    self._check_one_ndjson_verifier(ws, argv_log, script, base_e, full_set, expected)
            proc_inc = _run_bash(race_script, cwd=ws, env={**os.environ, "GO_ONLY": "true", "DISCOVERED_TESTS": ",".join(MDBX_REQUIRED[:-1]), "STUB_OUT": _ndjson_passes(MDBX_REQUIRED[:-1])})
            self.assertEqual((proc_inc.returncode != 0, "incomplete MDBX discovered set" in proc_inc.stderr), (True, True))

    def _make_dispatch_ws(self, td: str) -> tuple[Path, Path, Path, dict[str, str]]:
        ws, log, stub_bin = Path(td) / "ws", Path(td) / "calls.log", Path(td) / "bin"
        for sub in ("clients/go", "conformance"):
            (ws / sub).mkdir(parents=True)
        _write_exec(ws / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "DEV_ENV|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{RUBIN_P2P_INTEROP:-UNSET}}" "$*" >> "{log}"\nif [[ "$*" == *"TestCanonicalBlockRelayFixtureRows"* ]]; then printf "%s\\n" "${{RELAY_EVENT}}"; fi\nif [[ "$*" == *"TestSignDigest32ForConformanceFixture_Deterministic"* ]]; then if [[ -n "${{MLDSA_EVENT+x}}" ]]; then printf "%s\\n" "${{MLDSA_EVENT}}"; else printf \'{{"Action":"pass","Test":"TestSignDigest32ForConformanceFixture_Deterministic"}}\\n\'; fi; fi\nif [[ "$*" == *"./..."* && "$*" != *"TestCanonicalBlockRelayFixtureRows"* ]]; then exit "${{STUB_MAIN_RC:-${{STUB_RC:-0}}}}"; fi\nexit "${{STUB_RC:-0}}"\n')
        _write_exec(ws / "scripts" / "security" / "precheck.sh", f'#!/usr/bin/env bash\nprintf "PRECHECK|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "$*" >> "{log}"\nexit "${{STUB_RC:-0}}"\n')
        _write_exec(ws / "scripts" / "node-runtime-total-parity-gate.sh", f'#!/usr/bin/env bash\nprintf "NODE_PARITY|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" >> "{log}"\nexit "${{STUB_RC:-0}}"\n')
        _write_exec(stub_bin / "go", f'#!/usr/bin/env bash\nprintf "GO|%s|%s\\n" "$(basename "$PWD")" "$*" >> "{log}"\nif [[ "$*" == *"TestCanonicalBlockRelayFixtureRows"* ]]; then printf "%s\\n" "${{RELAY_EVENT}}"; fi\nif [[ "$*" == *"./..."* && "$*" != *"TestCanonicalBlockRelayFixtureRows"* ]]; then exit "${{STUB_MAIN_RC:-${{STUB_RC:-0}}}}"; fi\nexit "${{STUB_RC:-0}}"\n')
        _write_exec(stub_bin / "cat", '#!/usr/bin/env bash\nif [[ "${1:-}" == "/tmp/node-runtime-total-parity-report.json" ]]; then printf "{}\\n"; exit 0; fi\nPATH="${PATH#*:}" exec cat "$@"\n')
        base_env = {**{k: v for k, v in os.environ.items() if k not in {"RUBIN_SPEC_ROOT", "MLDSA_EVENT"}}, "PATH": f"{stub_bin}:{os.environ['PATH']}", "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1"}
        return ws, log, stub_bin, base_env

    def _check_go_tests_dispatch(self, ws: Path, log: Path, base_env: dict[str, str]) -> None:
        go_tests_script = _step_by_id(self.doc, "test", "go_tests")["run"]
        pass_ev, skip_ev, out_ev = (json.dumps({"Action": a, "Test": "TestCanonicalBlockRelayFixtureRows"}, separators=(",", ":"), allow_nan=False) for a in ("pass", "skip", "output"))
        go_relay, go_full = "DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -json ./node/p2p -run ^TestCanonicalBlockRelayFixtureRows$ -count=1", "DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -count=1 -skip ^(TestRubinConsensusCLI_RustParity_SeedRequests|FuzzRubinConsensusCLI_RustParity_(MerkleRoots|ParseTx|Sighash))$ ./..."
        dual_relay, dual_full = "GO|go|test -json ./node/p2p -run ^TestCanonicalBlockRelayFixtureRows$ -count=1", "GO|go|test ./..."
        go_cases = (("true", str(ws), pass_ev, True, [go_relay, go_full], {}), ("true", None, skip_ev, True, [go_relay, go_full], {}), ("true", None, out_ev, False, [go_relay], {}), ("true", None, pass_ev, False, [go_relay], {}), ("true", str(ws), skip_ev, False, [go_relay], {}), ("true", str(ws), pass_ev, False, [go_relay, go_full], {"STUB_MAIN_RC": "1"}), ("true", str(ws), pass_ev, False, [go_relay], {"STUB_RC": "1"}), ("false", str(ws), pass_ev, True, [dual_relay, dual_full], {}), ("false", None, skip_ev, True, [dual_relay, dual_full], {}), ("false", None, out_ev, False, [dual_relay], {}), ("false", None, pass_ev, False, [dual_relay], {}), ("false", str(ws), skip_ev, False, [dual_relay], {}), ("false", str(ws), pass_ev, False, [dual_relay, dual_full], {"STUB_MAIN_RC": "1"}), ("false", str(ws), pass_ev, False, [dual_relay], {"STUB_RC": "1"}))
        for idx, (go_flag, spec_root, rel_ev, want_ok, want_lines, extra_gt) in enumerate(go_cases):
            with self.subTest(go_tests_case=idx, go_only=go_flag):
                log.write_text("", encoding="utf-8")
                proc = _run_bash(go_tests_script, cwd=ws, env={**base_env, "GO_ONLY": go_flag, "RELAY_EVENT": rel_ev, **({"RUBIN_SPEC_ROOT": spec_root} if spec_root else {}), **extra_gt})
                self.assertEqual((proc.returncode == 0, log.read_text(encoding="utf-8").splitlines()), (want_ok, want_lines), proc.stderr)

    def _check_consensus_iso_dispatch(self, td: str) -> None:
        iso_repo, iso_log = Path(td) / "iso_repo", Path(td) / "iso.log"
        iso_tool_src = "import os, pathlib, sys; pathlib.Path(os.environ['ISO_LOG']).open('a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        rust_verify = "clients/rust/crates/rubin-consensus/src/verify_sig_openssl.rs"
        _git(Path(td), "init", "-q", str(iso_repo))
        iso_base = _commit_files(iso_repo, {"clients/go/consensus/verify_sig_openssl.go": "package consensus\n", rust_verify: "pub fn v() {}\n", "clients/go/node/a.go": "package node\n", "tools/check_consensus_openssl_isolation.py": iso_tool_src, ".github/workflows/ci.yml": "name: ci\n"}, "base")
        iso_verify = _commit_files(iso_repo, {"clients/go/consensus/verify_sig_openssl.go": "package consensus\n// edit\n"}, "verify")
        _git(iso_repo, "update-ref", "refs/remotes/origin/main", iso_verify)
        iso_rust_dual = _commit_files(iso_repo, {rust_verify: "pub fn v() { /* edit */ }\n"}, "rust_dual")
        _git(iso_repo, "checkout", "-q", iso_base)
        iso_rust_go = _commit_files(iso_repo, {rust_verify: "pub fn v() { /* edit */ }\n"}, "rust_go")
        _git(iso_repo, "checkout", "-q", iso_base)
        iso_other = _commit_files(iso_repo, {"clients/go/node/a.go": "package node\n// edit\n"}, "other")
        _git(iso_repo, "checkout", "-q", iso_base)
        iso_tool = _commit_files(iso_repo, {"tools/check_consensus_openssl_isolation.py": iso_tool_src + "# edit\n"}, "tool")
        _git(iso_repo, "checkout", "-q", iso_base)
        iso_wf, iso_script, iso_want = _commit_files(iso_repo, {".github/workflows/ci.yml": "name: ci\n# edit\n"}, "wf"), _step_by_id(self.doc, "policy", "consensus_openssl")["run"], ["clients/go/consensus/verify_sig_openssl.go clients/rust/crates/rubin-consensus/src/verify_sig_openssl.rs"]
        iso_cases = ((iso_verify, "true", "pull_request", "main", "", iso_want), (iso_verify, "false", "pull_request", "main", "", []), (iso_other, "true", "pull_request", "main", "", []), (iso_other, "false", "pull_request", "main", "", iso_want), (iso_verify, "false", "push", "", iso_base, iso_want), (iso_tool, "true", "pull_request", "main", "", ["--self-test"]), (iso_tool, "false", "pull_request", "main", "", [iso_want[0], "--self-test"]), (iso_wf, "true", "pull_request", "main", "", ["--self-test"]), (iso_wf, "false", "push", "", iso_base, ["--self-test"]), (iso_rust_go, "true", "pull_request", "main", "", iso_want), (iso_rust_dual, "false", "pull_request", "main", "", iso_want), (iso_rust_dual, "false", "push", "", iso_verify, iso_want))
        for idx, (commit, go_flag, ev_name, b_ref, ev_before, want_lines) in enumerate(iso_cases):
            with self.subTest(iso_case=idx, go_only=go_flag):
                _git(iso_repo, "checkout", "--detach", "-q", commit)
                iso_log.write_text("", encoding="utf-8")
                proc = _run_bash(iso_script, cwd=iso_repo, env={**os.environ, "ISO_LOG": str(iso_log), "GO_ONLY": go_flag, "GO_ROUTE_BASE_SHA": iso_base, "EVENT_NAME": ev_name, "BASE_REF": b_ref, "EVENT_BEFORE": ev_before})
                self.assertEqual((proc.returncode, "SKIP:" in proc.stdout, iso_log.read_text(encoding="utf-8").splitlines()), (0, not want_lines, want_lines), proc.stderr)

    def test_mldsa_smoke_dispatch_and_negative_events(self) -> None:
        if not (shutil.which("jq") or os.environ.get("CI")):
            self.skipTest("jq required for mldsa_smoke")
        script = _step_by_id(self.doc, "test", "mldsa_smoke")["run"]
        mldsa_skip = '{"Action":"skip","Test":"TestSignDigest32ForConformanceFixture_Deterministic"}'
        mldsa_out = '{"Action":"output","Output":"testing: warning: no tests to run"}'
        pos_cases = (("true", "DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -json -run ^TestSignDigest32ForConformanceFixture_Deterministic$ ./consensus -count=1"), ("false", "DEV_ENV|UNSET|UNSET|-- bash -lc cd clients/go && go test -json -run '^TestSignDigest32ForConformanceFixture_Deterministic$' ./consensus -count=1"))
        neg_cases = (("true", mldsa_skip, "was SKIPPED"), ("false", mldsa_skip, "was SKIPPED"), ("true", mldsa_out, "did not emit a PASS event"), ("false", mldsa_out, "did not emit a PASS event"))
        with tempfile.TemporaryDirectory() as td:
            ws, log, _, base_env = self._make_dispatch_ws(td)
            for go_flag, expected in pos_cases:
                with self.subTest(kind="positive", go_only=go_flag):
                    log.write_text("", encoding="utf-8")
                    proc = _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag})
                    self.assertEqual((proc.returncode, log.read_text(encoding="utf-8").splitlines(), _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag, "STUB_RC": "1"}).returncode != 0), (0, [expected], True), f"test:mldsa_smoke go={go_flag} {proc.stderr}")
            for go_flag, ev, needle in neg_cases:
                with self.subTest(kind="negative", go_only=go_flag, needle=needle):
                    proc_m = _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag, "MLDSA_EVENT": ev})
                    self.assertEqual((proc_m.returncode != 0, needle in proc_m.stderr), (True, True), proc_m.stderr)

    def test_dispatch_steps_honor_go_only_and_dual_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, log, _, base_env = self._make_dispatch_ws(td)
            node_rx = "Test(" + "|".join(n[4:] for n in NODE_RACE_REQUIRED) + ")$"
            dispatch_matrix = (("security_ai", "precheck", "true", "DEV_ENV|UNSET|UNSET|--go -- scripts/security/precheck.sh --ci"), ("security_ai", "precheck", "false", "PRECHECK|UNSET|--ci"), ("test", "fips_preflight", "true", "DEV_ENV|UNSET|UNSET|--go -- scripts/crypto/openssl/fips-preflight.sh"), ("test", "fips_preflight", "false", "DEV_ENV|UNSET|UNSET|-- scripts/crypto/openssl/fips-preflight.sh"), ("test", "conformance_go_tests", "true", "DEV_ENV|UNSET|UNSET|--go -- go -C conformance test -count=1 ./..."), ("test", "conformance_go_tests", "false", "GO|conformance|test ./..."), ("test", "go_cv_full", "true", "DEV_ENV|UNSET|UNSET|--go -- python3 conformance/runner/run_cv_bundle.py --go-only"), ("test", "go_cv_pv", "true", "DEV_ENV|UNSET|UNSET|--go -- python3 conformance/runner/run_cv_bundle.py --go-only --only-gates CV-PV-CACHE CV-PV-CURSOR CV-PV-DA CV-PV-DAG CV-PV-ERR CV-PV-MIXED CV-PV-STRESS"), ("test", "go_fuzz_inventory", "true", "DEV_ENV|UNSET|UNSET|--go -- scripts/ci/run_fuzz_stage2.sh --check-inventory"), ("conformance_fixtures_drift", "drift", "true", "DEV_ENV|UNSET|UNSET|--go -- python3 tools/check_conformance_fixtures_drift.py"), ("conformance_fixtures_drift", "drift", "false", "DEV_ENV|UNSET|UNSET|-- python3 tools/check_conformance_fixtures_drift.py"), ("test", "node_parity", "true", "DEV_ENV|UNSET|UNSET|--go -- bash scripts/node-runtime-total-parity-gate.sh"), ("test", "node_parity", "false", "NODE_PARITY|UNSET"), ("go_race_node", "node_race", "false", f'DEV_ENV|UNSET|UNSET|-- bash -lc cd clients/go && go test -race ./node -run "{node_rx}" -count=1'), ("go_race_node", "mdbx_race", "false", "DEV_ENV|UNSET|UNSET|-- bash -lc cd clients/go && go test -race ./internal/mdbx -run '^TestTreeRootRead' -count=1"))
            for job, sid, go_flag, expected in dispatch_matrix:
                with self.subTest(job=job, step=sid, go_only=go_flag):
                    script = _step_by_id(self.doc, job, sid)["run"]
                    log.write_text("", encoding="utf-8")
                    proc = _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag, "INSTALLED": "false", "EVENT_NAME": "pull_request"})
                    self.assertEqual((proc.returncode, log.read_text(encoding="utf-8").splitlines(), _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag, "INSTALLED": "false", "EVENT_NAME": "pull_request", "STUB_RC": "1"}).returncode != 0), (0, [expected], True), f"{job}:{sid} go={go_flag} {proc.stderr}")
            self._check_go_tests_dispatch(ws, log, base_env)
            self._check_consensus_iso_dispatch(td)

    def test_consensus_openssl_step_fail_closed_and_dual_compat(self) -> None:
        script = _step_by_id(self.doc, "policy", "consensus_openssl")["run"]
        with tempfile.TemporaryDirectory() as td:
            repo, git_bin, real_git = Path(td) / "repo", Path(td) / "git_bin", shutil.which("git")
            _git(Path(td), "init", "-q", str(repo))
            base = _commit_files(repo, {"clients/go/node/a.go": "package node\n"}, "base")
            head = _commit_files(repo, {"clients/go/node/a.go": "package node\n// h\n"}, "head")
            _git(repo, "checkout", "--detach", "-q", base)
            unrelated = _commit_files(repo, {"clients/go/node/b.go": "package node\n"}, "other")
            _git(repo, "checkout", "--detach", "-q", head)
            _write_exec(git_bin / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "diff" && -n "${{FAIL_DIFF_MATCH:-}}" && "$*" == *"${{FAIL_DIFF_MATCH}}"* ]]; then echo "fatal: diff failed" >&2; exit 128; fi\nexec "{real_git}" "$@"\n')
            go_env = {**os.environ, "GO_ONLY": "true", "GO_ROUTE_BASE_SHA": base, "EVENT_NAME": "pull_request", "BASE_REF": "main", "EVENT_BEFORE": ""}
            bad_cases = (({"GO_ROUTE_BASE_SHA": ""}, "invalid GO_ROUTE_BASE_SHA"), ({"GO_ROUTE_BASE_SHA": "not-a-sha"}, "invalid GO_ROUTE_BASE_SHA"), ({"GO_ROUTE_BASE_SHA": "0" * 40}, "base commit unavailable"), ({"GO_ROUTE_BASE_SHA": unrelated}, "not ancestor"), ({"PATH": f"{git_bin}:{os.environ['PATH']}", "FAIL_DIFF_MATCH": "verify_sig_openssl.go"}, "diff failed"), ({"PATH": f"{git_bin}:{os.environ['PATH']}", "FAIL_DIFF_MATCH": "check_consensus_openssl_isolation.py"}, "diff failed"), ({"GO_ONLY": ""}, "invalid GO_ONLY"), ({"GO_ONLY": "maybe"}, "invalid GO_ONLY"))
            for idx, (ov, needle) in enumerate(bad_cases):
                with self.subTest(bad_case=idx):
                    proc = _run_bash(script, cwd=repo, env={**go_env, **ov})
                    self.assertEqual((proc.returncode != 0, needle in proc.stderr, "SKIP:" in proc.stdout), (True, True, False), proc.stderr)
            dual_env = {**go_env, "GO_ONLY": "false", "PATH": f"{git_bin}:{os.environ['PATH']}"}
            proc_ok, proc_dual, proc_dual_fail, proc_push = _run_bash(script, cwd=repo, env=go_env), _run_bash(script, cwd=repo, env=dual_env), _run_bash(script, cwd=repo, env={**dual_env, "FAIL_DIFF_MATCH": "verify_sig_openssl.go"}), _run_bash(script, cwd=repo, env={**dual_env, "EVENT_NAME": "push", "EVENT_BEFORE": base})
            self.assertEqual((proc_ok.returncode, "SKIP:" in proc_ok.stdout, proc_dual.returncode, "SKIP:" in proc_dual.stdout, proc_dual_fail.returncode, "SKIP:" in proc_dual_fail.stdout, proc_push.returncode, "SKIP:" in proc_push.stdout), (0, True, 0, True, 0, True, 0, True), proc_ok.stderr + proc_dual.stderr)

    def test_policy_go_route_script_classification_and_fail_closed(self) -> None:
        go_route_script = _step_by_id(self.doc, "policy", "go_route")["run"]
        self.assertIn(LEGACY_SELECTOR_BLOB, go_route_script)
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            push_ov = {"EVENT_NAME": "push", "EVENT_REF": "refs/heads/main", "PUSH_BEFORE_SHA": head_mix, "PUSH_AFTER_SHA": merge_sha, "PUSH_CREATED_JSON": "false", "PUSH_DELETED_JSON": "false", "PUSH_FORCED_JSON": "false", "PR_HEAD_SHA": ""}
            for tag, ov, want_rt, want_co in (("go", {"PR_HEAD_SHA": head_go}, ("true", base_sha, head_go, merge_sha), head_go), ("mix", {"PR_HEAD_SHA": head_mix}, ("false", base_sha, head_mix, merge_sha), merge_sha), ("push", push_ov, ("false", "", merge_sha, merge_sha), merge_sha)):
                _git(repo, "checkout", "--detach", "-q", merge_sha)
                out_f = Path(td) / f"{tag}.out"
                proc = _run_bash(go_route_script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_f), **ov))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((_route_tuple(_parse_kv_output(out_f)), _git(repo, "rev-parse", "HEAD")), (want_rt, want_co), proc.stderr)

    def test_formal_gates_classify_verified_base_and_preserve_dual(self) -> None:
        want_env = {"GO_ONLY": "${{ needs.policy.outputs.go_only }}", "BASE_SHA": "${{ needs.policy.outputs.base_sha }}", "HEAD_SHA": "${{ needs.policy.outputs.head_sha }}", "INSTALLED": "${{ needs.policy.outputs.installed }}", "REPO_FULL_NAME": "${{ github.repository }}", "EVENT_REF": "${{ github.ref }}"}
        formal_s, ref_s = _step_by_id(self.doc, "formal", "formal_gate"), _step_by_id(self.doc, "formal_refinement", "formal_gate")
        self.assertEqual((formal_s["env"], ref_s["env"]), (want_env, want_env))
        scripts, formal_src = (("formal", formal_s["run"]), ("formal_refinement", ref_s["run"])), (REPO_ROOT / "tools" / "ci_formal_relevance.py").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            b_sha = _commit_files(repo, {"tools/ci_formal_relevance.py": formal_src, "clients/go/consensus/a.go": "package consensus\n", "clients/go/node/n.go": "package node\n", "clients/go/cmd/formal-trace/main.go": "package main\n", "README.md": "readme\n", "rubin-formal/RubinFormal/Foo.lean": "def x := 1\n"}, "base")
            h_cons = _commit_files(repo, {"clients/go/consensus/a.go": "package consensus\n// v2\n", "clients/go/node/n.go": "package node\n// h_cons\n"}, "h_cons")
            _git(repo, "checkout", "--detach", "-q", b_sha)
            m_cons = _commit_files(repo, {"clients/go/consensus/a.go": "package consensus\n// v2\n"}, "m_cons")
            _git(repo, "checkout", "--detach", "-q", b_sha)
            h_node = _commit_files(repo, {"clients/go/node/n.go": "package node\n// h_node\n"}, "h_node")
            _git(repo, "checkout", "--detach", "-q", b_sha)
            m_lean = _commit_files(repo, {"rubin-formal/RubinFormal/Foo.lean": "def x := 2\n"}, "m_lean")
            _git(repo, "checkout", "--detach", "-q", b_sha)
            h_trace = _commit_files(repo, {"clients/go/cmd/formal-trace/main.go": "package main\n// trace\n"}, "h_trace")
            _git(repo, "checkout", "--detach", "-q", b_sha)
            h_doc = _commit_files(repo, {"README.md": "readme\n// doc\n"}, "h_doc")
            both_t, both_f, trace_w, doc_w = {"formal": "true", "formal_refinement": "true"}, {"formal": "false", "formal_refinement": "false"}, {"formal": "false", "formal_refinement": "true"}, {"formal": "true", "formal_refinement": "false"}
            pos_cases = (("cons_go", h_cons, m_cons, "pull_request", "main", "true", b_sha, h_cons, both_t), ("cons_dual", h_cons, m_cons, "pull_request", "main", "false", b_sha, h_cons, both_f), ("node_go", h_node, m_lean, "pull_request", "main", "true", b_sha, h_node, both_f), ("node_dual", h_node, m_lean, "pull_request", "main", "false", b_sha, h_node, both_t), ("node_push", h_node, m_lean, "push", "", "false", "", h_node, both_t), ("trace_go", h_trace, m_lean, "pull_request", "main", "true", b_sha, h_trace, trace_w), ("trace_dual", h_trace, b_sha, "pull_request", "main", "false", b_sha, h_trace, trace_w), ("doc_dual", h_doc, b_sha, "pull_request", "main", "false", b_sha, h_doc, doc_w))
            for tag, head_co, origin_main, ev, bref, go_flag, base_arg, head_arg, want_map in pos_cases:
                _git(repo, "update-ref", "refs/remotes/origin/main", origin_main)
                _git(repo, "checkout", "--detach", "-q", head_co)
                for j, script in scripts:
                    out_f = Path(td) / f"{j}_{tag}.out"
                    proc = _run_bash(script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out_f), "GITHUB_EVENT_NAME": ev, "GITHUB_BASE_REF": bref, "GO_ONLY": go_flag, "BASE_SHA": base_arg, "HEAD_SHA": head_arg, "INSTALLED": "false", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_REF": "refs/heads/main"})
                    self.assertEqual((proc.returncode, _parse_kv_output(out_f)["run_formal"] if out_f.exists() else "", _git(repo, "rev-parse", "refs/remotes/origin/main"), _git(repo, "for-each-ref", "--format=%(refname)", "refs/remotes/origin/")), (0, want_map[j], origin_main, "refs/remotes/origin/main"), f"{j}:{tag} {proc.stderr}")
            _git(repo, "update-ref", "refs/remotes/origin/main", m_lean)
            _git(repo, "checkout", "--detach", "-q", h_node)
            neg_base = {**os.environ, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main", "GO_ONLY": "true", "BASE_SHA": b_sha, "HEAD_SHA": h_node, "INSTALLED": "false", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_REF": "refs/heads/main"}
            neg_cases = (({"HEAD_SHA": h_cons}, "mismatch"), ({"BASE_SHA": "bad"}, "invalid"), ({"BASE_SHA": ""}, "invalid"), ({"BASE_SHA": "0" * 40}, "mismatch"), ({"BASE_SHA": m_lean}, "not ancestor"), ({"GITHUB_EVENT_NAME": "schedule"}, "invalid"), ({"GO_ONLY": ""}, "invalid GO_ONLY"), ({"GO_ONLY": "maybe"}, "invalid GO_ONLY"), ({"INSTALLED": "maybe"}, "invalid INSTALLED"), ({"INSTALLED": "true", "GO_ONLY": "false"}, "invalid installed"), ({"INSTALLED": "true", "GITHUB_EVENT_NAME": "push"}, "invalid installed"))
            for idx, (ov, needle) in enumerate(neg_cases):
                for j, script in scripts:
                    out_f = Path(td) / f"{j}_neg_{idx}.out"
                    proc = _run_bash(script, cwd=repo, env={**neg_base, "GITHUB_OUTPUT": str(out_f), **ov})
                    self.assertEqual((proc.returncode != 0, needle in proc.stderr, out_f.exists(), _git(repo, "rev-parse", "refs/remotes/origin/main"), _git(repo, "for-each-ref", "--format=%(refname)", "refs/remotes/origin/")), (True, True, False, m_lean, "refs/remotes/origin/main"), f"{j}:neg_{idx} {proc.stderr}")

    def test_go_fmt_steps_require_gofmt_exit_before_empty_list(self) -> None:
        steps = (("go_fmt", "go", _step_by_id(self.doc, "test", "go_fmt")["run"]), ("conformance_go_fmt", "conformance", _step_by_id(self.doc, "test", "conformance_go_fmt")["run"]))
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log = Path(td) / "ws", Path(td) / "bin", Path(td) / "gofmt.log"
            (ws / "clients" / "go").mkdir(parents=True)
            (ws / "conformance").mkdir(parents=True)
            _write_exec(stub_bin / "gofmt", '#!/usr/bin/env bash\nprintf "%s|%s\\n" "$(basename "$PWD")" "$*" >> "$STUB_LOG"\nprintf "%s" "${STUB_OUT:-}"\nprintf "%s" "${STUB_ERR:-}" >&2\nexit "${STUB_RC:-0}"\n')
            base_env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}", "STUB_LOG": str(log)}
            cases = (("0", "", "", 0, "", "bad.go"), ("2", "", "parse error\n", 2, "parse error", "bad.go"), ("0", "bad.go\n", "", 1, "bad.go", "parse error"), ("2", "bad.go\n", "parse error\n", 2, "parse error", "bad.go"))
            for sid, want_dir, script in steps:
                for rc_in, out_in, err_in, want_rc, want_in, forbid_in in cases:
                    log.write_text("", encoding="utf-8")
                    proc = _run_bash(script, cwd=ws, env={**base_env, "STUB_RC": rc_in, "STUB_OUT": out_in, "STUB_ERR": err_in})
                    self.assertEqual((proc.returncode, bool(proc.stderr), want_in in proc.stderr, forbid_in in proc.stderr, log.read_text(encoding="utf-8").splitlines()), (want_rc, bool(want_in), True, False, [f"{want_dir}|-l ."]), f"{sid} rc={rc_in}: {proc.stderr}")

    def _repo_runner(self, repo: Path):
        return lambda cmd, **kw: subprocess.run(cmd, cwd=repo, **kw)

    def _git_diff_raw(self, repo: Path, base_sha: str, head_sha: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(["git", "diff", "--name-status", "-z", "--find-renames", "--find-copies", "--find-copies-harder", f"{base_sha}..{head_sha}"], cwd=repo, env={**os.environ, "LC_ALL": "C"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)

    def _run_push_pair(self, td: str, repo: Path, before_sha: str, after_sha: str, tag: str, *, checkout_sha: str | None = None, **extra: str) -> tuple[subprocess.CompletedProcess[str], dict[str, str], subprocess.CompletedProcess[str], dict[str, str]]:
        co_sha = after_sha if checkout_sha is None else checkout_sha
        _git(repo, "checkout", "--detach", "-q", co_sha)
        ci_out, cov_out = Path(td) / f"ci_{tag}.out", Path(td) / f"cov_{tag}.out"
        p_ci = _run_bash(self.policy_route_script, cwd=repo, env=_push_route_env(td, before_sha, after_sha, GITHUB_OUTPUT=str(ci_out), **extra))
        _git(repo, "checkout", "--detach", "-q", co_sha)
        p_cov = _run_bash(self.cov_route_script, cwd=repo, env=_push_route_env(td, before_sha, after_sha, GITHUB_OUTPUT=str(cov_out), **extra))
        return p_ci, (_parse_kv_output(ci_out) if ci_out.exists() else {}), p_cov, (_parse_kv_output(cov_out) if cov_out.exists() else {})

    def _run_observed_gates(self, td: str, repo: Path, kv: dict[str, str], *, event_name: str, base_sha: str, head_sha: str, extra_env: dict[str, str] | None = None, jobs: tuple[tuple[str, str], ...] = (("test", "test_gate"), ("formal", "formal_gate"), ("formal_refinement", "formal_gate"))) -> tuple[dict[str, tuple[int, bytes]], list[dict[str, object]]]:
        obs_bin, obs_log = _make_obs_python_bin(td)
        obs_log.write_text("", encoding="utf-8")
        is_pr = event_name == "pull_request"
        base_env = {**os.environ, "PATH": f"{obs_bin}:{os.environ['PATH']}", "RUNNER_TEMP": td, "PYTHONDONTWRITEBYTECODE": "1", "OBS_LOG": str(obs_log), "GITHUB_EVENT_NAME": event_name, "GITHUB_BASE_REF": "main" if is_pr else "", "RUBIN_TEST_RELEVANCE_BASE_SHA": base_sha if is_pr else "", "GO_ONLY": kv["go_only"], "BASE_SHA": kv["base_sha"], "HEAD_SHA": kv["head_sha"], "INSTALLED": kv["installed"], "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_REF": "refs/heads/main", **(extra_env or {})}
        results: dict[str, tuple[int, bytes]] = {}
        for job, sid in jobs:
            out_f = Path(td) / f"gate_{job}.out"
            out_f.unlink(missing_ok=True)
            proc = _run_bash(_step_by_id(self.doc, job, sid)["run"], cwd=repo, env={**base_env, "GITHUB_OUTPUT": str(out_f)})
            results[job] = (proc.returncode, out_f.read_bytes() if out_f.exists() else b"")
        return results, _read_jsonl(obs_log)

    def _run_pr_policy_and_cov(self, td: str, repo: Path, base_sha: str, head_sha: str, tag: str, **extra: str) -> tuple[str, str, subprocess.CompletedProcess[str], dict[str, str], subprocess.CompletedProcess[str], dict[str, str]]:
        ev_sha = _make_event_commit(repo, base_sha, head_sha, f"event {tag}")
        _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
        _git(repo, "checkout", "--detach", "-q", ev_sha)
        ci_out, cov_out = Path(td) / f"pr_ci_{tag}.out", Path(td) / f"pr_cov_{tag}.out"
        p_ci = _run_bash(self.policy_route_script, cwd=repo, env=_pr_route_env(td, base_sha, ev_sha, PR_HEAD_SHA=head_sha, GITHUB_OUTPUT=str(ci_out), **extra))
        ci_head = _git(repo, "rev-parse", "HEAD")
        _git(repo, "checkout", "--detach", "-q", head_sha)
        p_cov = _run_bash(self.cov_route_script, cwd=repo, env=_pr_route_env(td, base_sha, ev_sha, PR_HEAD_SHA=head_sha, GITHUB_OUTPUT=str(cov_out), **extra))
        return ev_sha, ci_head, p_ci, (_parse_kv_output(ci_out) if ci_out.exists() else {}), p_cov, (_parse_kv_output(cov_out) if cov_out.exists() else {})

    def _run_local_cli(self, td: str, repo: Path, base_sha: str, head_sha: str, tag: str, *, event_name: str = "local_candidate", extra_env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], bytes]:
        _git(repo, "checkout", "--detach", "-q", head_sha)
        sel_file, out_file = Path(td) / f"sel_{tag}.py", Path(td) / f"cli_{tag}.out"
        sel_file.write_bytes(subprocess.run(["git", "cat-file", "blob", f"{base_sha}:tools/ci_test_relevance.py"], cwd=repo, stdout=subprocess.PIPE, check=True).stdout)
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "GITHUB_EVENT_NAME": event_name, "RUBIN_TEST_RELEVANCE_BASE_SHA": base_sha, "RUBIN_TEST_RELEVANCE_HEAD_SHA": head_sha, "GITHUB_OUTPUT": str(out_file), **(extra_env or {})}
        proc = subprocess.run([sys.executable, "-I", str(sel_file), "--go-route"], cwd=repo, env=env, capture_output=True, text=True, check=False)
        return proc, (out_file.read_bytes() if out_file.exists() else b"")

    def _run_fips_case(self, td: str, repo: Path, sha: str, *, event_name: str = "schedule", repo_name: str = "2tbmz9y2xt-lang/rubin-protocol", ref: str = "refs/heads/main", extra_env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]]]:
        argv_log = Path(td) / "fips_argv.jsonl"
        argv_log.write_text("", encoding="utf-8")
        shutil.rmtree(repo / "artifacts", ignore_errors=True)
        clean_env = {k: v for k, v in os.environ.items() if k not in {"RUBIN_GO_ONLY", "RUBIN_P2P_INTEROP", "RUBIN_OPENSSL_SKIP_FIPS_GUARD"}}
        env = {**clean_env, "RUNNER_TEMP": td, "PYTHONDONTWRITEBYTECODE": "1", "GITHUB_EVENT_NAME": event_name, "GITHUB_REPOSITORY": repo_name, "GITHUB_REF": ref, "GITHUB_SHA": sha, "GITHUB_RUN_ID": "90123", "GITHUB_RUN_ATTEMPT": "2", "RUBIN_OPENSSL_FIPS_MODE": "only", "FIPS_LOG_FILE": str(argv_log), **(extra_env or {})}
        proc = _run_bash(self.fips_script, cwd=repo, env=env)
        return proc, _read_jsonl(argv_log)

    def _check_extra_go_transitions(self, td: str, repo: Path, base_j0: str, commit_g: str, j1: bytes) -> None:
        _git(repo, "checkout", "--detach", "-q", commit_g)
        extra_go = {"clients/go/node/extra.go": b"package node\n\nconst additionalRouteInput = 1\n"}
        gj_extra = _commit_bytes(repo, {GENESIS_J: j1, **extra_go}, "gj plus extra go")
        _git(repo, "checkout", "--detach", "-q", gj_extra)
        dec_pr = rel_subject.decide_go_route("pull_request", base_j0, gj_extra, self._repo_runner(repo), lambda p: (repo / p).exists())
        dec_lc = rel_subject.decide_go_route("local_candidate", base_j0, gj_extra, self._repo_runner(repo), lambda p: (repo / p).exists())
        p_gje_pr, out_gje_pr = self._run_local_cli(td, repo, base_j0, gj_extra, "gje_pr", event_name="pull_request")
        p_gje_lc, out_gje_lc = self._run_local_cli(td, repo, base_j0, gj_extra, "gje_lc", event_name="local_candidate")
        self.assertEqual(((dec_pr.valid, dec_pr.go_only, dec_pr.path_count), (dec_lc.valid, dec_lc.go_only, dec_lc.path_count), p_gje_pr.returncode, out_gje_pr, p_gje_lc.returncode, out_gje_lc), ((True, True, 5), (True, True, 5), 0, b"go_only=true\n", 0, b"go_only=true\n"))
        _git(repo, "checkout", "--detach", "-q", commit_g)
        j1_extra = _commit_bytes(repo, {GENESIS_J: j1, GENESIS_V: b"def genesis := 1\n", GENESIS_D[0]: b'{"id":"vault1"}\n', GENESIS_D[1]: b'{"id":"htlc1"}\n', GENESIS_D[2]: b'{"id":"multi1"}\n', **extra_go}, "j1 plus extra go")
        _git(repo, "checkout", "--detach", "-q", j1_extra)
        dec_f_pr = rel_subject.decide_go_route("pull_request", base_j0, j1_extra, self._repo_runner(repo), lambda p: (repo / p).exists())
        dec_f_lc = rel_subject.decide_go_route("local_candidate", base_j0, j1_extra, self._repo_runner(repo), lambda p: (repo / p).exists())
        p_ex_ci, kv_ex_ci, p_ex_cov, kv_ex_cov = self._run_push_pair(td, repo, base_j0, j1_extra, "ex_push")
        self.assertEqual(p_ex_ci.returncode, 0, p_ex_ci.stderr)
        self.assertEqual(p_ex_cov.returncode, 0, p_ex_cov.stderr)
        self.assertEqual(((dec_f_pr.valid, dec_f_pr.go_only, dec_f_pr.path_count), (dec_f_lc.valid, dec_f_lc.go_only, dec_f_lc.path_count), _route_tuple(kv_ex_ci), _route_tuple(kv_ex_cov)), ((True, True, 13), (True, True, 13), ("true", base_j0, j1_extra, j1_extra), ("true", base_j0, j1_extra, j1_extra)))

    def test_push_transition(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1, readme_j1, restored_j0 = h["repo"], str(h["base_j0"]), str(h["installed_j1"]), str(h["readme_j1"]), str(h["restored_j0"])
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, base_j0, installed_j1, "two_commit")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            self.assertEqual((_route_tuple(kv_ci), kv_ci["genesis_changed"], kv_ci["installed"]), (("true", base_j0, installed_j1, installed_j1), "false", "false"), p_ci.stderr)
            self.assertEqual(p_cov.returncode, 0, p_cov.stderr)
            self.assertEqual(_route_tuple(kv_cov), ("true", base_j0, installed_j1, installed_j1), p_cov.stderr)
            _git(repo, "checkout", "--detach", "-q", base_j0)
            one_j1 = _commit_bytes(repo, {GENESIS_G: b"package node\n// single\n", GENESIS_J: h["j1"], GENESIS_V: b"def genesis := 1\n", GENESIS_D[0]: b'{"id":"vault1"}\n', GENESIS_D[1]: b'{"id":"htlc1"}\n', GENESIS_D[2]: b'{"id":"multi1"}\n'}, "one commit j1")
            p_1ci, kv_1ci, p_1cov, kv_1cov = self._run_push_pair(td, repo, base_j0, one_j1, "one_commit")
            p_rest_ci, kv_rci, p_rest_cov, kv_rcov = self._run_push_pair(td, repo, readme_j1, restored_j0, "restore")
            self.assertEqual(p_1ci.returncode, 0, p_1ci.stderr)
            self.assertEqual(p_1cov.returncode, 0, p_1cov.stderr)
            self.assertEqual(p_rest_ci.returncode, 0, p_rest_ci.stderr)
            self.assertEqual(p_rest_cov.returncode, 0, p_rest_cov.stderr)
            self.assertEqual((_route_tuple(kv_1ci), _route_tuple(kv_1cov), _route_tuple(kv_rci), _route_tuple(kv_rcov)), (("true", base_j0, one_j1, one_j1), ("true", base_j0, one_j1, one_j1), ("false", "", restored_j0, restored_j0), ("false", "", restored_j0, restored_j0)))
            _git(repo, "checkout", "--detach", "-q", base_j0)
            old_sel = _commit_bytes(repo, {"tools/ci_test_relevance.py": b"import sys; raise SystemExit(99)\n"}, "pre rollout")
            rollout_j0 = _commit_bytes(repo, {"tools/ci_test_relevance.py": SELECTOR_PATH.read_bytes()}, "rollout")
            p_r0, kv_r0, p_c0, kv_c0 = self._run_push_pair(td, repo, old_sel, rollout_j0, "rollout")
            self.assertEqual(p_r0.returncode, 0, p_r0.stderr)
            self.assertEqual(p_c0.returncode, 0, p_c0.stderr)
            self.assertEqual((_route_tuple(kv_r0), _route_tuple(kv_c0)), (("false", "", rollout_j0, rollout_j0), ("false", "", rollout_j0, rollout_j0)))
            self._check_extra_go_transitions(td, repo, base_j0, str(h["commit_g"]), h["j1"])

    def _check_committed_push_selector_bytes(self, td: str, repo: Path, installed_j1: str, obs_bin: Path, obs_log: Path) -> None:
        fake_true = b"#!/usr/bin/env python3\nimport os, pathlib\npathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('go_only=true\\n', encoding='utf-8')\n"
        fake_false = fake_true.replace(b"go_only=true", b"go_only=false")
        self.assertEqual((len(fake_true), len(fake_false)), (131, 132))
        obs_env = {"PATH": f"{obs_bin}:{os.environ['PATH']}", "OBS_SEL_WRAP": "1", "OBS_LOG": str(obs_log)}
        for tag, sel_raw, want_ok in (("true", fake_true, True), ("false", fake_false, False)):
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            p_sel = _commit_bytes(repo, {"tools/ci_test_relevance.py": sel_raw}, f"sel {tag}")
            h_rm = _commit_bytes(repo, {"README.md": f"readme\n{tag}\n".encode()}, f"rm {tag}")
            obs_log.write_text("", encoding="utf-8")
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, p_sel, h_rm, f"reg_{tag}", **obs_env)
            recs = _read_jsonl(obs_log)
            want_raw = f"go_only={tag}\n".encode()
            self.assertEqual((len(recs), [r["argv"][-1] for r in recs], [bytes.fromhex(str(r["raw_hex"])) for r in recs]), (2, ["--main-push-route", "--main-push-route"], [want_raw, want_raw]))
            if want_ok:
                self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
                self.assertEqual(p_cov.returncode, 0, p_cov.stderr)
                self.assertEqual((_route_tuple(kv_ci), _route_tuple(kv_cov)), (("true", p_sel, h_rm, h_rm), ("true", p_sel, h_rm, h_rm)))
            else:
                self.assertEqual((p_ci.returncode != 0, kv_ci, p_cov.returncode != 0, kv_cov), (True, {}, True, {}))

    def test_push_retained(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, installed_j1, readme_j1, "retained")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            self.assertEqual(_route_tuple(kv_ci), ("true", installed_j1, readme_j1, readme_j1), p_ci.stderr)
            self.assertEqual(p_cov.returncode, 0, p_cov.stderr)
            self.assertEqual(_route_tuple(kv_cov), ("true", installed_j1, readme_j1, readme_j1), p_cov.stderr)
            obs_bin, obs_log = _make_obs_python_bin(td)
            self._check_committed_push_selector_bytes(td, repo, installed_j1, obs_bin, obs_log)
            for idx, bad_bytes in enumerate((b"go_only=false\n", b"go_only=true", b"go_only=true\x00\n", b"go_only=true\n\n")):
                extra = {"PATH": f"{obs_bin}:{os.environ['PATH']}", "OBS_SEL_WRAP": "1", "OBS_LOG": str(obs_log), "OBS_INJECT_BYTES_HEX": bad_bytes.hex()}
                p_bci, kv_bci, p_bcov, kv_bcov = self._run_push_pair(td, repo, installed_j1, readme_j1, f"bad_{idx}", **extra)
                self.assertEqual((p_bci.returncode != 0, kv_bci, p_bcov.returncode != 0, kv_bcov), (True, {}, True, {}))
            before_n = len(_read_jsonl(obs_log))
            extra_rc = {"PATH": f"{obs_bin}:{os.environ['PATH']}", "OBS_SEL_WRAP": "1", "OBS_LOG": str(obs_log), "OBS_INJECT_BYTES_HEX": b"go_only=true\n".hex(), "OBS_INJECT_RC": "1"}
            p_rc_ci, kv_rc_ci, p_rc_cov, kv_rc_cov = self._run_push_pair(td, repo, installed_j1, readme_j1, "bad_rc", **extra_rc)
            rc_recs = _read_jsonl(obs_log)[before_n:]
            self.assertEqual((p_rc_ci.returncode != 0, kv_rc_ci, p_rc_cov.returncode != 0, kv_rc_cov, len(rc_recs), [r["rc"] for r in rc_recs], [bytes.fromhex(str(r["raw_hex"])) for r in rc_recs]), (True, {}, True, {}, 2, [1, 1], [b"go_only=true\n", b"go_only=true\n"]))

    def test_push_unknown_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, commit_g, installed_j1, j1 = h["repo"], str(h["base_j0"]), str(h["commit_g"]), str(h["installed_j1"]), h["j1"]
            _git(repo, "checkout", "--detach", "-q", commit_g)
            bad_j1 = _commit_bytes(repo, {GENESIS_J: j1[:-1] + b" \n", GENESIS_V: b"def genesis := 1\n", GENESIS_D[0]: b'{"id":"vault1"}\n', GENESIS_D[1]: b'{"id":"htlc1"}\n', GENESIS_D[2]: b'{"id":"multi1"}\n'}, "perturbed j1")
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, base_j0, bad_j1, "perturbed")
            self.assertEqual((p_ci.returncode != 0, kv_ci, p_cov.returncode != 0, kv_cov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            _git(repo, "rm", "-q", GENESIS_J)
            _git(repo, "commit", "-m", "remove j")
            rm_j = _git(repo, "rev-parse", "HEAD")
            p_rci, kv_rci, p_rcov, kv_rcov = self._run_push_pair(td, repo, installed_j1, rm_j, "rm_j")
            self.assertEqual((p_rci.returncode != 0, kv_rci, p_rcov.returncode != 0, kv_rcov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            sym_j = _commit_symlink(repo, GENESIS_J, "other.json", "symlink j")
            p_sci, kv_sci, p_scov, kv_scov = self._run_push_pair(td, repo, installed_j1, sym_j, "sym_j")
            self.assertEqual((p_sci.returncode != 0, kv_sci, p_scov.returncode != 0, kv_scov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            cfg_h = _commit_bytes(repo, {"go.work": b"go 1.27\n"}, "go work")
            p_wci, kv_wci, p_wcov, kv_wcov = self._run_push_pair(td, repo, installed_j1, cfg_h, "gowork")
            self.assertEqual((p_wci.returncode != 0, kv_wci, p_wcov.returncode != 0, kv_wcov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", base_j0)
            unk_p = _commit_bytes(repo, {GENESIS_J: b'{"unknown":true}\n'}, "unk p")
            unk_h = _commit_bytes(repo, {GENESIS_G: b"package node\n// u\n", GENESIS_J: j1, GENESIS_V: b"def genesis := 1\n", GENESIS_D[0]: b'{"id":"vault1"}\n', GENESIS_D[1]: b'{"id":"htlc1"}\n', GENESIS_D[2]: b'{"id":"multi1"}\n'}, "unk to j1")
            p_uci, kv_uci, p_ucov, kv_ucov = self._run_push_pair(td, repo, unk_p, unk_h, "unk_p")
            self.assertEqual((p_uci.returncode != 0, kv_uci, p_ucov.returncode != 0, kv_ucov), (True, {}, True, {}))
            p_fci, kv_fci, p_fcov, kv_fcov = self._run_push_pair(td, repo, base_j0, installed_j1, "fork", REPO_FULL_NAME="fork/rubin-protocol")
            p_nci, kv_nci, p_ncov, kv_ncov = self._run_push_pair(td, repo, base_j0, installed_j1, "nonmain", EVENT_REF="refs/heads/topic")
            self.assertEqual(p_fci.returncode, 0, p_fci.stderr)
            self.assertEqual(p_fcov.returncode, 0, p_fcov.stderr)
            self.assertEqual(p_nci.returncode, 0, p_nci.stderr)
            self.assertEqual(p_ncov.returncode, 0, p_ncov.stderr)
            self.assertEqual((_route_tuple(kv_fci), _route_tuple(kv_fcov), _route_tuple(kv_nci), _route_tuple(kv_ncov)), (("false", "", installed_j1, installed_j1),) * 4)

    def test_push_rust_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            orig_rs = (repo / RUST_TARGET_SCHED).read_bytes()
            rust_h = _commit_bytes(repo, {RUST_TARGET_SCHED: orig_rs + b"\n"}, "rust edit")
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, installed_j1, rust_h, "rust_h")
            self.assertEqual((p_ci.returncode != 0, kv_ci, p_cov.returncode != 0, kv_cov), (True, {}, True, {}))
            restored_r = _commit_bytes(repo, {RUST_TARGET_SCHED: orig_rs}, "restore r")
            p_bci, kv_bci, p_bcov, kv_bcov = self._run_push_pair(td, repo, rust_h, restored_r, "rust_p_only")
            self.assertEqual((p_bci.returncode != 0, kv_bci, p_bcov.returncode != 0, kv_bcov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", rust_h)
            same_bad_r = _commit_bytes(repo, {"README.md": b"readme\nwrong r both\n"}, "same wrong r")
            p_sci, kv_sci, p_scov, kv_scov = self._run_push_pair(td, repo, rust_h, same_bad_r, "same_bad_r")
            self.assertEqual((p_sci.returncode != 0, kv_sci, p_scov.returncode != 0, kv_scov), (True, {}, True, {}))

    def _check_push_bad_metadata(self, td: str, repo: Path, base_j0: str, commit_g: str, installed_j1: str, fake_sel: bytes) -> None:
        _git(repo, "checkout", "--detach", "-q", base_j0)
        side_p = _commit_bytes(repo, {"README.md": b"side\n"}, "non ancestor")
        fail_git = Path(td) / "fail_mb_git"
        _write_exec(fail_git / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "merge-base" ]]; then exit 128; fi\nexec "{shutil.which("git")}" "$@"\n')
        bad_meta = (
            (installed_j1, {}), ("", {}), ("0" * 40, {}), ("bad", {}), ("e" * 40, {}), (side_p, {}),
            (base_j0, {"PUSH_AFTER_SHA": commit_g}), (base_j0, {"PATH": f"{fail_git}:{os.environ['PATH']}"}),
        )
        for idx, (bef, ov) in enumerate(bad_meta):
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, bef, installed_j1, f"meta_{idx}", **ov)
            self.assertEqual((p_ci.returncode != 0, kv_ci, p_cov.returncode != 0, kv_cov), (True, {}, True, {}), f"meta_{idx}")
        p_co_ci, kv_co_ci, p_co_cov, kv_co_cov = self._run_push_pair(td, repo, base_j0, installed_j1, "bad_co", checkout_sha=base_j0)
        self.assertEqual((p_co_ci.returncode != 0, kv_co_ci, p_co_cov.returncode != 0, kv_co_cov), (True, {}, True, {}))
        _git(repo, "checkout", "--detach", "-q", installed_j1)
        (repo / "dirty_j1.tmp").write_text("x\n", encoding="utf-8")
        p_dj_ci, kv_dj_ci, p_dj_cov, kv_dj_cov = self._run_push_pair(td, repo, base_j0, installed_j1, "dirty_j1")
        (repo / "dirty_j1.tmp").unlink()
        self.assertEqual((p_dj_ci.returncode != 0, kv_dj_ci, p_dj_cov.returncode != 0, kv_dj_cov), (True, {}, True, {}))
        _git(repo, "checkout", "--detach", "-q", installed_j1)
        _git(repo, "rm", "-q", "tools/ci_test_relevance.py")
        _git(repo, "commit", "-m", "rm sel p")
        miss_p = _git(repo, "rev-parse", "HEAD")
        miss_h = _commit_bytes(repo, {"tools/ci_test_relevance.py": fake_sel}, "acc h over miss p")
        _git(repo, "checkout", "--detach", "-q", installed_j1)
        err_p = _commit_bytes(repo, {"tools/ci_test_relevance.py": b"raise SystemExit(1)\n"}, "err p")
        err_h = _commit_bytes(repo, {"tools/ci_test_relevance.py": fake_sel}, "acc h over err p")
        for tag, bp, bh in (("miss_p", miss_p, miss_h), ("err_p", err_p, err_h)):
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, bp, bh, tag)
            self.assertEqual((p_ci.returncode != 0, kv_ci, p_cov.returncode != 0, kv_cov), (True, {}, True, {}), tag)

    def _check_symlink_selector_precheck(self, td: str, repo: Path, installed_j1: str, fake_sel: bytes) -> None:
        obs_bin, obs_log = _make_obs_python_bin(td)
        obs_log.write_text("", encoding="utf-8")
        _git(repo, "checkout", "--detach", "-q", installed_j1)
        sym_p_reg = _commit_bytes(repo, {"tools/ci_test_relevance.py": fake_sel}, "reg fake sel")
        sym_p = _commit_mode_change(repo, "tools/ci_test_relevance.py", "120000", "symlink sel p")
        sym_h = _commit_bytes(repo, {"tools/ci_test_relevance.py": fake_sel, "README.md": b"readme\nsym\n"}, "accepting h")
        self.assertEqual((sym_p_reg != sym_p, _git(repo, "rev-parse", f"{sym_p_reg}:tools/ci_test_relevance.py")), (True, _git(repo, "rev-parse", f"{sym_p}:tools/ci_test_relevance.py")))
        obs_base = {"PATH": f"{obs_bin}:{os.environ['PATH']}", "OBS_SEL_WRAP": "1", "OBS_LOG": str(obs_log)}
        m_reg, m_sym = Path(td) / "push_reg.marker", Path(td) / "push_sym.marker"
        p_rci, kv_rci, p_rcov, kv_rcov = self._run_push_pair(td, repo, sym_p_reg, sym_h, "sym_p_reg", FAKE_SEL_MARKER=str(m_reg), **obs_base)
        n_after_reg = len(_read_jsonl(obs_log))
        self.assertEqual(p_rci.returncode, 0, p_rci.stderr)
        self.assertEqual(p_rcov.returncode, 0, p_rcov.stderr)
        self.assertEqual((_route_tuple(kv_rci), _route_tuple(kv_rcov), m_reg.is_file(), n_after_reg), (("true", sym_p_reg, sym_h, sym_h), ("true", sym_p_reg, sym_h, sym_h), True, 2), p_rci.stderr + p_rcov.stderr)
        p_sci, kv_sci, p_scov, kv_scov = self._run_push_pair(td, repo, sym_p, sym_h, "sym_p", FAKE_SEL_MARKER=str(m_sym), **obs_base)
        self.assertEqual((p_sci.returncode != 0, kv_sci, p_scov.returncode != 0, kv_scov, m_sym.exists(), len(_read_jsonl(obs_log))), (True, {}, True, {}, False, n_after_reg))
        m_pr_reg, m_pr_sym = Path(td) / "pr_reg.marker", Path(td) / "pr_sym.marker"
        _, _, p_prr_ci, kv_prr_ci, p_prr_cov, kv_prr_cov = self._run_pr_policy_and_cov(td, repo, sym_p_reg, sym_h, "pr_sym_reg", FAKE_SEL_MARKER=str(m_pr_reg), **obs_base)
        n_after_pr_reg = len(_read_jsonl(obs_log))
        self.assertEqual((p_prr_ci.returncode, kv_prr_ci.get("go_only"), p_prr_cov.returncode, kv_prr_cov.get("go_only"), m_pr_reg.is_file(), n_after_pr_reg - n_after_reg), (0, "true", 0, "true", True, 2), p_prr_ci.stderr + p_prr_cov.stderr)
        _, _, p_prs_ci, kv_prs_ci, p_prs_cov, kv_prs_cov = self._run_pr_policy_and_cov(td, repo, sym_p, sym_h, "pr_sym", FAKE_SEL_MARKER=str(m_pr_sym), **obs_base)
        self.assertEqual((p_prs_ci.returncode != 0, kv_prs_ci, p_prs_cov.returncode != 0, kv_prs_cov, m_pr_sym.exists(), len(_read_jsonl(obs_log))), (True, {}, True, {}, False, n_after_pr_reg))

    def test_push_selector_origin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1, readme_j1, j0 = h["repo"], str(h["base_j0"]), str(h["installed_j1"]), str(h["readme_j1"]), h["j0"]
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            refusing_h = _commit_bytes(repo, {"tools/ci_test_relevance.py": b"raise SystemExit(1)\n", "README.md": b"readme\nrefuse h\n"}, "refusing h")
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, installed_j1, refusing_h, "h_refuses")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            self.assertEqual(_route_tuple(kv_ci), ("true", installed_j1, refusing_h, refusing_h), p_ci.stderr)
            self.assertEqual(p_cov.returncode, 0, p_cov.stderr)
            self.assertEqual(_route_tuple(kv_cov), ("true", installed_j1, refusing_h, refusing_h), p_cov.stderr)
            fake_sel = (
                b"#!/usr/bin/env python3\nimport os, pathlib\n"
                b"m = os.environ.get('FAKE_SEL_MARKER')\n"
                b"if m: pathlib.Path(m).write_text('ran\\n', encoding='utf-8')\n"
                b"pathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('go_only=true\\n', encoding='utf-8')\n"
            )
            self._check_symlink_selector_precheck(td, repo, installed_j1, fake_sel)
            self._check_push_bad_metadata(td, repo, base_j0, str(h["commit_g"]), installed_j1, fake_sel)
            for flag in ("PUSH_CREATED_JSON", "PUSH_DELETED_JSON", "PUSH_FORCED_JSON"):
                for idx, bad in enumerate(("", "null", '"false"', "0", "true")):
                    for tag_s, b_s, h_s in (("j1", base_j0, installed_j1), ("j0", readme_j1, str(h["restored_j0"]))):
                        p_fci, kv_fci, p_fcov, kv_fcov = self._run_push_pair(td, repo, b_s, h_s, f"{tag_s}_{flag}_{idx}", **{flag: bad})
                        self.assertEqual((p_fci.returncode != 0, kv_fci, p_fcov.returncode != 0, kv_fcov), (True, {}, True, {}))
            p_wa_ci, kv_wa_ci, p_wa_cov, kv_wa_cov = self._run_push_pair(td, repo, readme_j1, str(h["restored_j0"]), "j0_wrong_after", PUSH_AFTER_SHA=installed_j1)
            self.assertEqual((p_wa_ci.returncode != 0, kv_wa_ci, p_wa_cov.returncode != 0, kv_wa_cov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", str(h["restored_j0"]))
            (repo / "dirty.tmp").write_text("x\n", encoding="utf-8")
            p_dci, kv_dci, p_dcov, kv_dcov = self._run_push_pair(td, repo, readme_j1, str(h["restored_j0"]), "j0_dirty")
            (repo / "dirty.tmp").unlink()
            self.assertEqual((p_dci.returncode != 0, kv_dci, p_dcov.returncode != 0, kv_dcov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            mode_j0 = _commit_bytes(repo, {GENESIS_J: j0}, "j0 644")
            mode_j0_755 = _commit_mode_change(repo, GENESIS_J, "100755", "j0 755")
            p_mci, kv_mci, p_mcov, kv_mcov = self._run_push_pair(td, repo, installed_j1, mode_j0_755, "j0_755")
            self.assertEqual((mode_j0 != mode_j0_755, p_mci.returncode != 0, kv_mci, p_mcov.returncode != 0, kv_mcov), (True, True, {}, True, {}))

    def test_push_formal_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": installed_j1, "RUN_ID": "81001", "RUN_ATTEMPT": "1"}
            env = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=False, run_refinement_job=True, run_test=True, event_name="push", event_before=base_j0)
            proc = _run_bash(self.validator_script, cwd=repo, env=env)
            self.assertEqual((proc.returncode, "formal: mandatory run_formal=true" in proc.stderr, "formal_refinement:" in proc.stderr), (1, True, False), proc.stderr)

    def test_push_refinement_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": installed_j1, "RUN_ID": "81002", "RUN_ATTEMPT": "1"}
            env_r = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=True, run_refinement_job=False, run_test=True, event_name="push", event_before=base_j0)
            p_r = _run_bash(self.validator_script, cwd=repo, env=env_r)
            self.assertEqual((p_r.returncode, "formal_refinement: mandatory run_formal=true" in p_r.stderr, "formal: mandatory" in p_r.stderr), (1, True, False), p_r.stderr)
            env_b = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=False, run_refinement_job=False, run_test=True, event_name="push", event_before=base_j0)
            p_b = _run_bash(self.validator_script, cwd=repo, env=env_b)
            self.assertEqual((p_b.returncode, "formal: mandatory run_formal=true" in p_b.stderr, "formal_refinement: mandatory run_formal=true" in p_b.stderr), (1, True, True), p_b.stderr)

    def test_push_test_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1, readme_j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"]), str(h["readme_j1"])
            iso_script = _step_by_id(self.doc, "policy", "consensus_openssl")["run"]
            for tag, p_sha, h_sha in (("pos_tr", base_j0, installed_j1), ("pos_rm", installed_j1, readme_j1)):
                p_ci, kv_ci, _, _ = self._run_push_pair(td, repo, p_sha, h_sha, tag)
                self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
                gates, obs = self._run_observed_gates(td, repo, kv_ci, event_name="push", base_sha=p_sha, head_sha=h_sha)
                p_iso = _run_bash(iso_script, cwd=repo, env={**os.environ, "GO_ONLY": kv_ci["go_only"], "GO_ROUTE_BASE_SHA": kv_ci["base_sha"], "EVENT_NAME": "push", "BASE_REF": "", "EVENT_BEFORE": p_sha})
                meta = {"GO_ONLY": "true", "BASE_SHA": p_sha, "HEAD_SHA": h_sha, "EVENT_SHA": h_sha, "RUN_ID": "81003", "RUN_ATTEMPT": "1"}
                p_ok = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=p_sha))
                self.assertEqual((gates["test"], gates["formal"], gates["formal_refinement"], [r["event"] for r in obs], [r["argv"][1:] for r in obs], p_iso.returncode, p_ok.returncode, "validator gate passed" in p_ok.stdout), ((0, b"run_test=true\n"), (0, b"run_formal=true\n"), (0, b"run_formal=true\n"), ["push", "push", "push"], [[], ["--job", "formal"], ["--job", "formal_refinement"]], 0, 0, True), p_ok.stderr)
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta_tr = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": installed_j1, "RUN_ID": "81003", "RUN_ATTEMPT": "1"}
            p_bad = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta_tr, go_only=True, run_formal=True, run_test=False, event_name="push", event_before=base_j0))
            self.assertEqual((p_bad.returncode, "test: mandatory run_test=true" in p_bad.stderr), (1, True), p_bad.stderr)
            for s_job, s_name in (("test", "go_cv_pv"), ("test", "go_tests"), ("conformance_fixtures_drift", "drift"), ("formal_refinement", "lean_build"), ("formal_refinement", "refinement_run")):
                p_skip = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta_tr, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=base_j0, step_overrides={s_job: {s_name: "skipped"}}))
                self.assertEqual((p_skip.returncode, s_name in p_skip.stderr), (1, True), p_skip.stderr)

    def test_push_before_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, commit_g, installed_j1 = h["repo"], str(h["base_j0"]), str(h["commit_g"]), str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": installed_j1, "RUN_ID": "81004", "RUN_ATTEMPT": "1"}
            env_bad = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=commit_g)
            proc = _run_bash(self.validator_script, cwd=repo, env=env_bad)
            self.assertEqual((proc.returncode, "push before=" in proc.stderr), (1, True), proc.stderr)
            for job in ("formal", "formal_refinement"):
                fg_script = _step_by_id(self.doc, job, "formal_gate")["run"]
                for idx, ov in enumerate(({"HEAD_SHA": commit_g}, {"BASE_SHA": ""}, {"REPO_FULL_NAME": "fork/rubin-protocol"}, {"EVENT_REF": "refs/heads/topic"}, {"BASE_SHA": installed_j1})):
                    out_f = Path(td) / f"fg_{job}_{idx}.out"
                    p_fg = _run_bash(fg_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out_f), "GITHUB_EVENT_NAME": "push", "GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "INSTALLED": "false", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_REF": "refs/heads/main", **ov})
                    self.assertEqual((p_fg.returncode != 0, out_f.exists()), (True, False))
            for bad_b in ("0" * 40, installed_j1):
                p_pb = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "BASE_SHA": bad_b}, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=bad_b))
                self.assertEqual((p_pb.returncode, "push before=" in p_pb.stderr), (1, True), p_pb.stderr)
            _git(repo, "checkout", "--detach", "-q", commit_g)
            p_hd = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "HEAD_SHA": commit_g}, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=base_j0))
            self.assertEqual((p_hd.returncode, "push head_sha=" in p_hd.stderr), (1, True), p_hd.stderr)

    def test_push_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": installed_j1, "RUN_ID": "81005", "RUN_ATTEMPT": "1"}
            env_miss_skip = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, cargo_hit=False, event_name="push", event_before=base_j0, step_overrides={"security_ai": {"install_cargo_audit": "skipped"}})
            p_bad = _run_bash(self.validator_script, cwd=repo, env=env_miss_skip)
            self.assertEqual((p_bad.returncode, "install_cargo_audit" in p_bad.stderr), (1, True), p_bad.stderr)
            for hit in (False, True):
                p_ok = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, cargo_hit=hit, event_name="push", event_before=base_j0))
                self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            ws, log, _, base_env = self._make_dispatch_ws(td)
            precheck_s = _step_by_id(self.doc, "security_ai", "precheck")["run"]
            for ev, inst, want in (("push", "false", "PRECHECK|UNSET|--ci"), ("pull_request", "true", "PRECHECK|UNSET|--ci"), ("pull_request", "false", "DEV_ENV|UNSET|UNSET|--go -- scripts/security/precheck.sh --ci")):
                log.write_text("", encoding="utf-8")
                p_pre = _run_bash(precheck_s, cwd=ws, env={**base_env, "GO_ONLY": "true", "INSTALLED": inst, "EVENT_NAME": ev})
                self.assertEqual((p_pre.returncode, log.read_text(encoding="utf-8").splitlines()), (0, [want]), p_pre.stderr)
            for bad_go, bad_inst in (("true", ""), ("", "false")):
                log.write_text("", encoding="utf-8")
                p_bad_pre = _run_bash(precheck_s, cwd=ws, env={**base_env, "GO_ONLY": bad_go, "INSTALLED": bad_inst, "EVENT_NAME": "pull_request"})
                self.assertEqual((p_bad_pre.returncode != 0, log.read_text(encoding="utf-8")), (True, ""))

    def test_push_missing_devnet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, commit_g, j1 = h["repo"], str(h["base_j0"]), str(h["commit_g"]), h["j1"]
            full_map = {GENESIS_J: j1, GENESIS_V: b"def genesis := 1\n", GENESIS_D[0]: b'{"id":"vault1"}\n', GENESIS_D[1]: b'{"id":"htlc1"}\n', GENESIS_D[2]: b'{"id":"multi1"}\n'}
            _git(repo, "checkout", "--detach", "-q", commit_g)
            miss_htlc = _commit_bytes(repo, {k: v for k, v in full_map.items() if k != GENESIS_D[1]}, "omit htlc")
            p_ci, kv_ci, p_cov, kv_cov = self._run_push_pair(td, repo, base_j0, miss_htlc, "omit_htlc")
            self.assertEqual((p_ci.returncode != 0, kv_ci, p_cov.returncode != 0, kv_cov), (True, {}, True, {}))
            p_pr_ok, out_pr_ok = self._run_local_cli(td, repo, base_j0, miss_htlc, "pr_omit_htlc", event_name="pull_request")
            self.assertEqual((p_pr_ok.returncode, out_pr_ok), (0, b"go_only=true\n"))
            for idx, omit_k in enumerate((GENESIS_D[0], GENESIS_D[2], GENESIS_V)):
                _git(repo, "checkout", "--detach", "-q", commit_g)
                h_om = _commit_bytes(repo, {k: v for k, v in full_map.items() if k != omit_k}, f"omit {idx}")
                p_oci, kv_oci, p_ocov, kv_ocov = self._run_push_pair(td, repo, base_j0, h_om, f"om_{idx}")
                self.assertEqual((p_oci.returncode != 0, kv_oci, p_ocov.returncode != 0, kv_ocov), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", base_j0)
            no_g = _commit_bytes(repo, full_map, "omit g")
            p_ng, kv_ng, p_ngc, kv_ngc = self._run_push_pair(td, repo, base_j0, no_g, "omit_g")
            self.assertEqual((p_ng.returncode != 0, kv_ng, p_ngc.returncode != 0, kv_ngc), (True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", commit_g)
            with_mp = _commit_bytes(repo, {**full_map, "conformance/fixtures/CV-MEMPOOL.json": b'{"gate":"CV-MEMPOOL","vectors":[1]}\n'}, "extra mempool")
            p_mp_ci, kv_mp_ci, p_mp_cov, kv_mp_cov = self._run_push_pair(td, repo, base_j0, with_mp, "mp_push")
            p_mp_pr, out_mp_pr = self._run_local_cli(td, repo, base_j0, with_mp, "mp_pr", event_name="pull_request")
            p_mp_lc, out_mp_lc = self._run_local_cli(td, repo, base_j0, with_mp, "mp_lc", event_name="local_candidate")
            ev_mp, ci_head_mp, p_pr_mci, kv_pr_mci, p_pr_mcov, kv_pr_mcov = self._run_pr_policy_and_cov(td, repo, base_j0, with_mp, "mp_pr_wf")
            self.assertEqual(p_pr_mci.returncode, 0, p_pr_mci.stderr)
            self.assertEqual(p_pr_mcov.returncode, 0, p_pr_mcov.stderr)
            self.assertEqual((p_mp_ci.returncode != 0, kv_mp_ci, p_mp_cov.returncode != 0, kv_mp_cov, p_mp_pr.returncode, out_mp_pr, p_mp_lc.returncode, out_mp_lc, ci_head_mp, _route_tuple(kv_pr_mci), kv_pr_mci["installed"], _route_tuple(kv_pr_mcov)), (True, {}, True, {}, 0, b"go_only=false\n", 0, b"go_only=false\n", ev_mp, ("false", base_j0, with_mp, ev_mp), "false", ("false", base_j0, with_mp, ev_mp)))

    def test_pr_genesis_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1, j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"]), h["j1"]
            _git(repo, "checkout", "--detach", "-q", base_j0)
            gj_h = _commit_bytes(repo, {GENESIS_G: b"package node\n// gj\n", GENESIS_J: j1}, "gj only")
            ev_gj, ci_h_gj, p_ci, kv_ci, p_cov, kv_cov = self._run_pr_policy_and_cov(td, repo, base_j0, gj_h, "gj")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            self.assertEqual(p_cov.returncode, 0, p_cov.stderr)
            self.assertEqual((ci_h_gj, kv_ci["genesis_changed"], kv_ci["installed"], _route_tuple(kv_ci), _route_tuple(kv_cov)), (gj_h, "true", "false", ("true", base_j0, gj_h, ev_gj), ("true", base_j0, gj_h, ev_gj)), p_ci.stderr)
            _git(repo, "checkout", "--detach", "-q", gj_h)
            gates, obs = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=base_j0, head_sha=gj_h)
            self.assertEqual(len(obs), 3)
            self.assertEqual((gates["test"], gates["formal"], gates["formal_refinement"], [r["event"] for r in obs], [r["argv"][1:] for r in obs], [r["head_oid"] for r in obs], obs[0]["test_base"], obs[1]["base_ref_oid"], obs[2]["base_ref_oid"]), ((0, b"run_test=true\n"), (0, b"run_formal=true\n"), (0, b"run_formal=true\n"), ["pull_request"] * 3, [[], ["--job", "formal"], ["--job", "formal_refinement"]], [gj_h] * 3, base_j0, base_j0, base_j0))
            p_lc, out_lc = self._run_local_cli(td, repo, base_j0, gj_h, "gj_lc")
            meta_gj = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": gj_h, "EVENT_SHA": ev_gj, "RUN_ID": "82001", "RUN_ATTEMPT": "1"}
            p_val = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta_gj, go_only=True, run_formal=True, run_test=True, genesis_changed=True))
            ev_full, ci_h_full, p_fci, kv_fci, _, _ = self._run_pr_policy_and_cov(td, repo, base_j0, installed_j1, "gjvd")
            self.assertEqual(p_fci.returncode, 0, p_fci.stderr)
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            f_gates, _ = self._run_observed_gates(td, repo, kv_fci, event_name="pull_request", base_sha=base_j0, head_sha=installed_j1)
            ev_g, ci_h_g, p_gci, kv_gci, _, _ = self._run_pr_policy_and_cov(td, repo, base_j0, str(h["commit_g"]), "g_only")
            self.assertEqual(p_gci.returncode, 0, p_gci.stderr)
            _git(repo, "checkout", "--detach", "-q", str(h["commit_g"]))
            g_gates, _ = self._run_observed_gates(td, repo, kv_gci, event_name="pull_request", base_sha=base_j0, head_sha=str(h["commit_g"]))
            meta_g = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": str(h["commit_g"]), "EVENT_SHA": ev_g, "RUN_ID": "82009", "RUN_ATTEMPT": "1"}
            p_g_val = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta_g, go_only=True, run_formal=False, run_test=True, genesis_changed=False))
            self.assertEqual((p_lc.returncode, out_lc, p_val.returncode, ci_h_full, kv_fci["genesis_changed"], kv_fci["installed"], f_gates["formal"], f_gates["formal_refinement"], ci_h_g, kv_gci["genesis_changed"], g_gates["formal"], g_gates["formal_refinement"], p_g_val.returncode, ev_full != installed_j1), (0, b"go_only=true\n", 0, installed_j1, "true", "false", (0, b"run_formal=true\n"), (0, b"run_formal=true\n"), str(h["commit_g"]), "false", (0, b"run_formal=false\n"), (0, b"run_formal=false\n"), 0, True))
            git_bin, diff_log, real_git = Path(td) / "gbin", Path(td) / "jdiff.log", shutil.which("git")
            _write_exec(git_bin / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "diff" && "${{2:-}}" == "--quiet" && "$*" == *"{GENESIS_J}"* ]]; then printf "%s\\n" "$*" >> "{diff_log}"; exit 128; fi\nexec "{real_git}" "$@"\n')
            _git(repo, "checkout", "--detach", "-q", ev_gj)
            out_128 = Path(td) / "p128.out"
            p_128 = _run_bash(self.policy_route_script, cwd=repo, env=_pr_route_env(td, base_j0, ev_gj, PR_HEAD_SHA=gj_h, GITHUB_OUTPUT=str(out_128), PATH=f"{git_bin}:{os.environ['PATH']}"))
            self.assertEqual((p_128.returncode != 0, out_128.exists(), f"diff --quiet {base_j0} {gj_h} -- {GENESIS_J}" in diff_log.read_text(encoding="utf-8")), (True, False, True))

    def test_pr_genesis_formal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"])
            ev_sha = _make_event_commit(repo, base_j0, installed_j1, "ev gj")
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": ev_sha, "RUN_ID": "82002", "RUN_ATTEMPT": "1"}
            p_f = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=False, run_refinement_job=True, run_test=True, genesis_changed=True))
            self.assertEqual((p_f.returncode, "formal: mandatory run_formal=true" in p_f.stderr, "formal_refinement: mandatory run_formal=true" in p_f.stderr), (1, True, False), p_f.stderr)
            p_t = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=False, genesis_changed=True))
            self.assertEqual((p_t.returncode, "test: mandatory run_test=true" in p_t.stderr), (1, True), p_t.stderr)
            good_env = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, genesis_changed=True)
            for ov, needle in (({"POLICY_GENESIS_CHANGED": ""}, "genesis_changed"), ({"POLICY_GENESIS_CHANGED": "yes"}, "genesis_changed"), ({"EXPECTED_PR_BASE_SHA": str(h["commit_g"])}, "PR base/head"), ({"EXPECTED_PR_HEAD_SHA": str(h["commit_g"])}, "PR base/head"), ({"EXPECTED_EVENT_SHA": installed_j1}, "expected_event_sha")):
                p_b = _run_bash(self.validator_script, cwd=repo, env={**good_env, **ov})
                self.assertEqual((p_b.returncode, needle in p_b.stderr), (1, True), p_b.stderr)
            p_g_push = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "EVENT_SHA": installed_j1}, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=base_j0, genesis_changed=True))
            _git(repo, "checkout", "--detach", "-q", ev_sha)
            p_g_dual = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "GO_ONLY": "false"}, go_only=False, run_formal=True, run_test=True, genesis_changed=True))
            self.assertEqual((p_g_push.returncode, "genesis_changed requires Go-only" in p_g_push.stderr, p_g_dual.returncode, "genesis_changed requires Go-only" in p_g_dual.stderr), (1, True, 1, True), p_g_push.stderr + p_g_dual.stderr)

    def test_pr_genesis_refinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"])
            ev_sha = _make_event_commit(repo, base_j0, installed_j1, "ev gjr")
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": base_j0, "HEAD_SHA": installed_j1, "EVENT_SHA": ev_sha, "RUN_ID": "82003", "RUN_ATTEMPT": "1"}
            p_r = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=True, run_refinement_job=False, run_test=True, genesis_changed=True))
            self.assertEqual((p_r.returncode, "formal_refinement: mandatory run_formal=true" in p_r.stderr, "formal: mandatory run_formal=true" in p_r.stderr), (1, True, False), p_r.stderr)
            p_both = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=False, run_refinement_job=False, run_test=True, genesis_changed=True))
            self.assertEqual((p_both.returncode, "formal: mandatory run_formal=true" in p_both.stderr, "formal_refinement: mandatory run_formal=true" in p_both.stderr), (1, True, True), p_both.stderr)

    def test_push_dual_test_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0 = h["repo"], str(h["base_j0"])
            _git(repo, "checkout", "--detach", "-q", base_j0)
            meta = {"GO_ONLY": "false", "BASE_SHA": "", "HEAD_SHA": base_j0, "EVENT_SHA": base_j0, "RUN_ID": "82004", "RUN_ATTEMPT": "1"}
            p_bad = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, run_formal=True, run_test=False, event_name="push"))
            self.assertEqual((p_bad.returncode, "test: mandatory run_test=true" in p_bad.stderr), (1, True), p_bad.stderr)
            p_ok = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, run_formal=True, run_test=True, event_name="push"))
            self.assertEqual((p_ok.returncode, "validator gate passed" in p_ok.stdout), (0, True), p_ok.stderr)
            p_df = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, run_formal_job=False, run_refinement_job=True, run_test=True, event_name="push"))
            self.assertEqual((p_df.returncode, "formal: mandatory run_formal=true" in p_df.stderr, "formal_refinement: mandatory run_formal=true" in p_df.stderr), (1, True, False), p_df.stderr)
            p_dr = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, run_formal_job=True, run_refinement_job=False, run_test=True, event_name="push"))
            self.assertEqual((p_dr.returncode, "formal_refinement: mandatory run_formal=true" in p_dr.stderr, "formal: mandatory run_formal=true" in p_dr.stderr), (1, True, False), p_dr.stderr)
            p_db = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "BASE_SHA": base_j0}, go_only=False, run_formal=True, run_test=True, event_name="push"))
            p_ev = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, run_formal=True, run_test=True, event_name="schedule"))
            self.assertEqual((p_db.returncode, "DUAL push expects empty base_sha" in p_db.stderr, p_ev.returncode, "invalid event_name=" in p_ev.stderr), (1, True, 1, True), p_db.stderr + p_ev.stderr)

    def _check_j0_pr_controls(self, td: str, repo: Path, base_j0: str, restored_j0: str) -> None:
        controls = (
            ("readme", {"README.md": b"readme\nctrl\n"}, (b"run_test=false\n", b"run_formal=true\n", b"run_formal=false\n"), False),
            ("tool", {"tools/check_formal_coverage.py": b"print('ctrl')\n"}, (b"run_test=true\n", b"run_formal=true\n", b"run_formal=false\n"), True),
        )
        for c_tag, c_base in (("pre", base_j0), ("post", restored_j0)):
            for s_tag, files, want_raw, want_test in controls:
                _git(repo, "checkout", "--detach", "-q", c_base)
                h_c = _commit_bytes(repo, files, f"j0 {c_tag} {s_tag}")
                ev_c, ci_h_c, p_cci, kv_cci, p_ccov, kv_ccov = self._run_pr_policy_and_cov(td, repo, c_base, h_c, f"j0_{c_tag}_{s_tag}")
                self.assertEqual(p_cci.returncode, 0, p_cci.stderr)
                self.assertEqual(p_ccov.returncode, 0, p_ccov.stderr)
                _git(repo, "checkout", "--detach", "-q", ev_c)
                g_c, _ = self._run_observed_gates(td, repo, kv_cci, event_name="pull_request", base_sha=c_base, head_sha=h_c)
                meta_c = {"GO_ONLY": "false", "BASE_SHA": c_base, "HEAD_SHA": h_c, "EVENT_SHA": ev_c, "RUN_ID": "82100", "RUN_ATTEMPT": "1"}
                p_vc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta_c, go_only=False, run_formal_job=True, run_refinement_job=False, run_test=want_test, installed=False))
                self.assertEqual((ci_h_c, _route_tuple(kv_cci), kv_cci["installed"], _route_tuple(kv_ccov), (g_c["test"], g_c["formal"], g_c["formal_refinement"]), p_vc.returncode), (ev_c, ("false", c_base, h_c, ev_c), "false", ("false", c_base, h_c, ev_c), tuple((0, r) for r in want_raw), 0), p_vc.stderr)

    def _check_installed_pr_gates_and_validator(self, td: str, repo: Path, base_sha: str, head_sha: str, ev_sha: str, kv_ci: dict[str, str], want_raw: tuple[bytes, bytes, bytes], run_id: str, tag: str) -> None:
        _git(repo, "checkout", "--detach", "-q", head_sha)
        gates, obs = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=base_sha, head_sha=head_sha)
        self.assertEqual(gates, {"test": (0, b"run_test=true\n"), "formal": (0, b"run_formal=true\n"), "formal_refinement": (0, b"run_formal=true\n")}, tag)
        self.assertEqual(len(obs), 3, tag)
        got_calls = [(r["event"], r["argv"], r["head_oid"], r["rc"]) for r in obs]
        want_calls = [("pull_request", ["tools/ci_test_relevance.py"], head_sha, 0), ("pull_request", ["tools/ci_formal_relevance.py", "--job", "formal"], head_sha, 0), ("pull_request", ["tools/ci_formal_relevance.py", "--job", "formal_refinement"], head_sha, 0)]
        got_raw = (bytes.fromhex(str(obs[0]["raw_hex"])), bytes.fromhex(str(obs[1]["raw_hex"])), bytes.fromhex(str(obs[2]["raw_hex"])))
        self.assertEqual((got_calls, obs[0]["test_base"], obs[1]["base_ref_oid"], obs[2]["base_ref_oid"], got_raw), (want_calls, base_sha, base_sha, base_sha, want_raw), tag)
        meta = {"GO_ONLY": "true", "BASE_SHA": base_sha, "HEAD_SHA": head_sha, "EVENT_SHA": ev_sha, "RUN_ID": run_id, "RUN_ATTEMPT": "1"}
        p_v = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, installed=True))
        self.assertEqual((p_v.returncode, "validator gate passed" in p_v.stdout), (0, True), f"{tag}: {p_v.stderr}")

    def test_installed_pr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, include_origin=True)
            repo, installed_j1, base_j0, restored_j0 = h["repo"], str(h["installed_j1"]), str(h["base_j0"]), str(h["restored_j0"])
            _git(repo, "checkout", "-q", "-b", "feat-readme", installed_j1)
            h_readme = _commit_bytes(repo, {"README.md": b"readme\ninstalled pr\n"}, "installed readme")
            _git(repo, "push", "-q", "origin", "feat-readme")
            dec_pr = rel_subject.decide_go_route("pull_request", installed_j1, h_readme, self._repo_runner(repo), lambda p: (repo / p).exists())
            self.assertTrue(dec_pr.valid)
            self.assertTrue(dec_pr.go_only)
            self.assertEqual(dec_pr.path_count, 2)
            ev_r, ci_h_r, p_ci, kv_ci, p_cov, kv_cov = self._run_pr_policy_and_cov(td, repo, installed_j1, h_readme, "inst_readme")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            self.assertEqual(p_cov.returncode, 0, p_cov.stderr)
            self.assertEqual((ci_h_r, _route_tuple(kv_ci), kv_ci["installed"], kv_ci["genesis_changed"], _route_tuple(kv_cov)), (h_readme, ("true", installed_j1, h_readme, ev_r), "true", "false", ("true", installed_j1, h_readme, ev_r)), p_ci.stderr)
            self._check_installed_pr_gates_and_validator(td, repo, installed_j1, h_readme, ev_r, kv_ci, (b"run_test=false\n", b"run_formal=true\n", b"run_formal=false\n"), "82101", "readme")
            cql_out, dep_out = Path(td) / "cql.out", Path(td) / "dep.out"
            _git(repo, "checkout", "--detach", "-q", ev_r)
            p_cql = _run_bash(_step_by_id(self.codeql_doc, "classify", "go_route")["run"], cwd=repo, env=_pr_route_env(td, installed_j1, ev_r, PR_HEAD_SHA=h_readme, GITHUB_OUTPUT=str(cql_out)))
            p_dep = _run_bash(_step_by_id(self.depsub_doc, "dependency-submission", "go_route")["run"], cwd=repo, env=_pr_route_env(td, installed_j1, ev_r, PR_HEAD_SHA=h_readme, PR_HEAD_REF="feat-readme", GITHUB_OUTPUT=str(dep_out)))
            self.assertEqual(p_cql.returncode, 0, p_cql.stderr)
            self.assertEqual(p_dep.returncode, 0, p_dep.stderr)
            kv_cql, kv_dep = _parse_kv_output(cql_out), _parse_kv_output(dep_out)
            self.assertEqual((_route_tuple(kv_cql), _parse_codeql_matrix(kv_cql["matrix"]), kv_dep["detectors_categories"], kv_dep["snapshot_sha"], kv_dep["snapshot_ref"]), (("true", installed_j1, h_readme, ev_r), _expected_codeql_matrix(), "GoMod", h_readme, "refs/heads/feat-readme"))
            cases = (
                ("tool", {"tools/check_formal_coverage.py": b"print('v2')\n"}, (b"run_test=true\n", b"run_formal=true\n", b"run_formal=false\n"), "82102"),
                ("g", {GENESIS_G: b"package node\n// g2\n"}, (b"run_test=true\n", b"run_formal=false\n", b"run_formal=false\n"), "82103"),
                ("v", {GENESIS_V: b"def genesis := 2\n"}, (b"run_test=false\n", b"run_formal=true\n", b"run_formal=true\n"), "82104"),
                ("gr", {GENESIS_G: b"package node\n// gr\n", "README.md": b"readme\ngr\n"}, (b"run_test=true\n", b"run_formal=true\n", b"run_formal=false\n"), "82105"),
            )
            for tag, files, want_raw, run_id in cases:
                _git(repo, "checkout", "--detach", "-q", installed_j1)
                h_b = _commit_bytes(repo, files, f"inst {tag}")
                ev_b, ci_h_b, p_bci, kv_bci, p_bcov, kv_bcov = self._run_pr_policy_and_cov(td, repo, installed_j1, h_b, f"inst_{tag}")
                self.assertEqual(p_bci.returncode, 0, f"{tag}: {p_bci.stderr}")
                self.assertEqual(p_bcov.returncode, 0, f"{tag}: {p_bcov.stderr}")
                self.assertEqual((ci_h_b, _route_tuple(kv_bci), kv_bci["installed"], kv_bci["genesis_changed"], _route_tuple(kv_bcov)), (h_b, ("true", installed_j1, h_b, ev_b), "true", "false", ("true", installed_j1, h_b, ev_b)), tag)
                self._check_installed_pr_gates_and_validator(td, repo, installed_j1, h_b, ev_b, kv_bci, want_raw, run_id, tag)
                if tag == "gr":
                    perf_out = Path(td) / "perf_gr.out"
                    _git(repo, "checkout", "--detach", "-q", ev_b)
                    p_perf = _run_bash(_step_by_id(self.perf_doc, "runtime-perf", "go_route")["run"], cwd=repo, env=_pr_route_env(td, installed_j1, ev_b, PR_HEAD_SHA=h_b, GITHUB_OUTPUT=str(perf_out)))
                    self.assertEqual(p_perf.returncode, 0, p_perf.stderr)
                    self.assertEqual((_route_tuple(_parse_kv_output(perf_out)), _git(repo, "rev-parse", "HEAD")), (("true", installed_j1, h_b, ev_b), h_b))
            self._check_j0_pr_controls(td, repo, base_j0, restored_j0)

    def test_installed_local(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1, restored_j0 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"]), str(h["restored_j0"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_tool = _commit_bytes(repo, {"tools/check_formal_coverage.py": b"print('local')\n"}, "tool local")
            p_tool, out_tool = self._run_local_cli(td, repo, installed_j1, h_tool, "inst_tool")
            self.assertEqual((p_tool.returncode, out_tool), (0, b"go_only=true\n"), p_tool.stderr)
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_g = _commit_bytes(repo, {GENESIS_G: b"package node\n// lg\n"}, "local g")
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_v = _commit_bytes(repo, {GENESIS_V: b"def genesis := 3\n"}, "local v")
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_gr = _commit_bytes(repo, {GENESIS_G: b"package node\n// lgr\n", "README.md": b"readme\nlgr\n"}, "local gr")
            for tag, h_sha, want_eps in (("tool", h_tool, 2), ("readme", readme_j1, 2), ("g", h_g, 2), ("v", h_v, 2), ("gr", h_gr, 4)):
                _git(repo, "checkout", "--detach", "-q", h_sha)
                d_pr = rel_subject.decide_go_route("pull_request", installed_j1, h_sha, self._repo_runner(repo), lambda p: (repo / p).exists())
                d_lc = rel_subject.decide_go_route("local_candidate", installed_j1, h_sha, self._repo_runner(repo), lambda p: (repo / p).exists())
                p_lc, out_lc = self._run_local_cli(td, repo, installed_j1, h_sha, f"lc_{tag}")
                self.assertEqual(((d_pr.valid, d_pr.go_only, d_pr.path_count), (d_lc.valid, d_lc.go_only, d_lc.path_count), p_lc.returncode, out_lc), ((True, True, want_eps), (True, True, want_eps), 0, b"go_only=true\n"), tag)
            p_res_pr, out_res_pr = self._run_local_cli(td, repo, readme_j1, restored_j0, "res_pr", event_name="pull_request")
            p_res_lc, out_res_lc = self._run_local_cli(td, repo, readme_j1, restored_j0, "res_lc", event_name="local_candidate")
            self.assertEqual((p_res_pr.returncode, out_res_pr, p_res_lc.returncode, out_res_lc), (0, b"go_only=false\n", 0, b"go_only=false\n"))
            ev_res, ci_h_res, p_rci, kv_rci, p_rcov, kv_rcov = self._run_pr_policy_and_cov(td, repo, readme_j1, restored_j0, "res_pr_wf")
            self.assertEqual((p_rci.returncode, p_rcov.returncode), (0, 0), p_rci.stderr + p_rcov.stderr)
            self.assertEqual((ci_h_res, _route_tuple(kv_rci), kv_rci["installed"], kv_rci["genesis_changed"], _route_tuple(kv_rcov)), (ev_res, ("false", readme_j1, restored_j0, ev_res), "false", "false", ("false", readme_j1, restored_j0, ev_res)))

    def test_installed_test(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            _, _, p_ci, kv_ci, _, _ = self._run_pr_policy_and_cov(td, repo, installed_j1, readme_j1, "it")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            gates, obs = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=installed_j1, head_sha=readme_j1)
            self.assertEqual(len(obs), 3)
            self.assertEqual((gates["test"], bytes.fromhex(str(obs[0]["raw_hex"])), obs[0]["argv"][1:], obs[0]["head_oid"], obs[0]["test_base"]), ((0, b"run_test=true\n"), b"run_test=false\n", [], readme_j1, installed_j1))

    def test_installed_formal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_g = _commit_bytes(repo, {GENESIS_G: b"package node\n// inst g\n"}, "inst g")
            _, _, p_ci, kv_ci, _, _ = self._run_pr_policy_and_cov(td, repo, installed_j1, h_g, "if")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            _git(repo, "checkout", "--detach", "-q", h_g)
            gates, obs = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=installed_j1, head_sha=h_g)
            self.assertEqual(len(obs), 3)
            self.assertEqual((gates["formal"], bytes.fromhex(str(obs[1]["raw_hex"])), obs[1]["argv"][1:], obs[1]["head_oid"], obs[1]["base_ref_oid"]), ((0, b"run_formal=true\n"), b"run_formal=false\n", ["--job", "formal"], h_g, installed_j1))

    def test_installed_refinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            _, _, p_ci, kv_ci, _, _ = self._run_pr_policy_and_cov(td, repo, installed_j1, readme_j1, "ir")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            gates, obs = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=installed_j1, head_sha=readme_j1)
            self.assertEqual(len(obs), 3)
            self.assertEqual((gates["formal_refinement"], bytes.fromhex(str(obs[2]["raw_hex"])), obs[2]["argv"][1:], obs[2]["head_oid"], obs[2]["base_ref_oid"]), ((0, b"run_formal=true\n"), b"run_formal=false\n", ["--job", "formal_refinement"], readme_j1, installed_j1))

    def test_installed_validator_formal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            ev_sha = _make_event_commit(repo, installed_j1, readme_j1, "ev ivf")
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": installed_j1, "HEAD_SHA": readme_j1, "EVENT_SHA": ev_sha, "RUN_ID": "83001", "RUN_ATTEMPT": "1"}
            p_f = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=False, run_refinement_job=True, run_test=True, installed=True))
            self.assertEqual((p_f.returncode, "formal: mandatory run_formal=true" in p_f.stderr), (1, True), p_f.stderr)
            good = _build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, installed=True)
            for ov, needle in (({"POLICY_INSTALLED": ""}, "installed"), ({"POLICY_INSTALLED": "yes"}, "installed"), ({"POLICY_GENESIS_CHANGED": "true"}, "cannot both be true")):
                p_b = _run_bash(self.validator_script, cwd=repo, env={**good, **ov})
                self.assertEqual((p_b.returncode, needle in p_b.stderr), (1, True), p_b.stderr)
            _git(repo, "checkout", "--detach", "-q", ev_sha)
            p_dual = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "GO_ONLY": "false"}, go_only=False, run_formal=True, run_test=True, installed=True))
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            p_push = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, {**meta, "EVENT_SHA": readme_j1}, go_only=True, run_formal=True, run_test=True, event_name="push", event_before=installed_j1, installed=True))
            self.assertEqual((p_dual.returncode, "installed requires Go-only" in p_dual.stderr, p_push.returncode, "installed requires Go-only" in p_push.stderr), (1, True, 1, True), p_dual.stderr + p_push.stderr)

    def test_installed_validator_refinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            ev_sha = _make_event_commit(repo, installed_j1, readme_j1, "ev ivr")
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": installed_j1, "HEAD_SHA": readme_j1, "EVENT_SHA": ev_sha, "RUN_ID": "83002", "RUN_ATTEMPT": "1"}
            p_r = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=True, run_refinement_job=False, run_test=True, installed=True))
            self.assertEqual((p_r.returncode, "formal_refinement: mandatory run_formal=true" in p_r.stderr), (1, True), p_r.stderr)
            p_both = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal_job=False, run_refinement_job=False, run_test=True, installed=True))
            p_t = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=False, installed=True))
            self.assertEqual((p_both.returncode, "formal: mandatory" in p_both.stderr, "formal_refinement: mandatory" in p_both.stderr, p_t.returncode, "test: mandatory" in p_t.stderr), (1, True, True, 1, True))

    def test_installed_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            _, _, p_ci, kv_ci, _, _ = self._run_pr_policy_and_cov(td, repo, installed_j1, readme_j1, "io")
            self.assertEqual(p_ci.returncode, 0, p_ci.stderr)
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            dup_res, _ = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=installed_j1, head_sha=readme_j1, extra_env={"OBS_INJECT_BYTES_HEX": b"run_test=false\nrun_test=false\n".hex(), "OBS_INJECT_RC": "0"}, jobs=(("test", "test_gate"),))
            self.assertEqual((dup_res["test"][0] != 0, dup_res["test"][1]), (True, b""))
            for key, job, sid in (("run_test", "test", "test_gate"), ("run_formal", "formal", "formal_gate"), ("run_formal", "formal_refinement", "formal_gate")):
                for raw, rc in ((b"", "0"), (f"{key}=false\n{key}=false\n".encode(), "0"), (f"{key}=maybe\n".encode(), "0"), (f"{key}=false\x00\n".encode(), "0"), (f"{key}=false".encode(), "0"), (f"{key}=false\n".encode(), "1")):
                    res, _ = self._run_observed_gates(td, repo, kv_ci, event_name="pull_request", base_sha=installed_j1, head_sha=readme_j1, extra_env={"OBS_INJECT_BYTES_HEX": raw.hex(), "OBS_INJECT_RC": rc}, jobs=((job, sid),))
                    self.assertEqual((res[job][0] != 0, res[job][1]), (True, b""), f"{job} raw={raw!r} rc={rc}")
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_refuse = _commit_bytes(repo, {"tools/ci_test_relevance.py": b"raise SystemExit(1)\n", "README.md": b"readme\nrefuse\n"}, "h refuse")
            ev_hr, _, p_hr, kv_hr, p_hr_cov, kv_hr_cov = self._run_pr_policy_and_cov(td, repo, installed_j1, h_refuse, "inst_ref")
            self.assertEqual(p_hr.returncode, 0, p_hr.stderr)
            self.assertEqual(p_hr_cov.returncode, 0, p_hr_cov.stderr)
            self.assertEqual((_route_tuple(kv_hr), _route_tuple(kv_hr_cov)), (("true", installed_j1, h_refuse, ev_hr), ("true", installed_j1, h_refuse, ev_hr)))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            fake_sel = b"#!/usr/bin/env python3\nimport os, pathlib\npathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('go_only=true\\n', encoding='utf-8')\n"
            h_rust_acc = _commit_bytes(repo, {"tools/ci_test_relevance.py": fake_sel, RUST_TARGET_SCHED: (repo / RUST_TARGET_SCHED).read_bytes() + b"\n"}, "h accept bad r")
            _, _, p_ra, kv_ra, p_ra_cov, kv_ra_cov = self._run_pr_policy_and_cov(td, repo, installed_j1, h_rust_acc, "inst_ra")
            ev_fk, _, p_fk, kv_fk, p_fk_cov, kv_fk_cov = self._run_pr_policy_and_cov(td, repo, installed_j1, readme_j1, "inst_fk", PR_HEAD_REPO="fork/rubin-protocol")
            ev_nm, _, p_nm, kv_nm, p_nm_cov, kv_nm_cov = self._run_pr_policy_and_cov(td, repo, installed_j1, readme_j1, "inst_nm", PR_BASE_REF="dev")
            self.assertEqual((p_fk.returncode, p_fk_cov.returncode, p_nm.returncode, p_nm_cov.returncode), (0, 0, 0, 0), p_fk.stderr + p_fk_cov.stderr + p_nm.stderr + p_nm_cov.stderr)
            self.assertEqual((p_ra.returncode != 0, kv_ra, p_ra_cov.returncode != 0, kv_ra_cov, kv_fk["go_only"], kv_fk["installed"], kv_fk_cov["go_only"], kv_nm["go_only"], kv_nm["installed"], kv_nm_cov["go_only"], ev_fk != readme_j1, ev_nm != readme_j1), (True, {}, True, {}, "false", "false", "false", "false", "false", "false", True, True))

    def _check_installed_rust_and_lookup_faults(self, td: str, repo: Path, base_j0: str, installed_j1: str, h_g: str) -> None:
        _git(repo, "checkout", "--detach", "-q", installed_j1)
        orig_rs = (repo / RUST_TARGET_SCHED).read_bytes()
        bad_r_b = _commit_bytes(repo, {RUST_TARGET_SCHED: orig_rs + b"\n"}, "bad r base")
        restored_r_h = _commit_bytes(repo, {RUST_TARGET_SCHED: orig_rs}, "restore r head")
        _git(repo, "checkout", "--detach", "-q", bad_r_b)
        same_bad_r_h = _commit_bytes(repo, {"README.md": b"readme\nbad r\n"}, "same bad r head")
        for tag, b_s, h_s in (("base_r_only", bad_r_b, restored_r_h), ("same_bad_r", bad_r_b, same_bad_r_h)):
            p_pr, out_pr = self._run_local_cli(td, repo, b_s, h_s, f"{tag}_pr", event_name="pull_request")
            p_lc, out_lc = self._run_local_cli(td, repo, b_s, h_s, f"{tag}_lc", event_name="local_candidate")
            self.assertEqual((p_pr.returncode, out_pr, p_lc.returncode, out_lc), (1, b"", 1, b""), tag)
        fail_j_bin = Path(td) / "fail_j_git"
        _write_exec(fail_j_bin / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "ls-tree" && "${{2:-}}" == "-z" && "${{3:-}}" == "{installed_j1}" && "${{5:-}}" == "{GENESIS_J}" ]]; then exit 128; fi\nexec "{shutil.which("git")}" "$@"\n')
        extra_fail = {"PATH": f"{fail_j_bin}:{os.environ['PATH']}"}
        p_fj_pr, out_fj_pr = self._run_local_cli(td, repo, installed_j1, h_g, "fj_pr", event_name="pull_request", extra_env=extra_fail)
        p_fj_lc, out_fj_lc = self._run_local_cli(td, repo, installed_j1, h_g, "fj_lc", event_name="local_candidate", extra_env=extra_fail)
        _git(repo, "checkout", "--detach", "-q", base_j0)
        _git(repo, "rm", "-q", GENESIS_J)
        _git(repo, "commit", "-m", "old no j")
        old_b = _git(repo, "rev-parse", "HEAD")
        old_h = _commit_bytes(repo, {GENESIS_G: b"package node\n// old g\n"}, "old g")
        p_old_pr, out_old_pr = self._run_local_cli(td, repo, old_b, old_h, "old_pr", event_name="pull_request")
        self.assertEqual((p_fj_pr.returncode, out_fj_pr, p_fj_lc.returncode, out_fj_lc, p_old_pr.returncode, out_old_pr), (1, b"", 1, b"", 0, b"go_only=true\n"))

    def test_installed_identity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1, j1 = h["repo"], str(h["base_j0"]), str(h["installed_j1"]), h["j1"]
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            bad_j1 = _commit_bytes(repo, {GENESIS_G: b"package node\n// g\n", GENESIS_J: j1[:-1] + b" \n"}, "perturb j1")
            p_p1, out_p1 = self._run_local_cli(td, repo, installed_j1, bad_j1, "pert_pr", event_name="pull_request")
            self.assertEqual((p_p1.returncode, out_p1), (1, b""))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            h_g = _commit_bytes(repo, {GENESIS_G: b"package node\n// g ok\n"}, "g on j1")
            obs_bin, obs_log = _make_obs_python_bin(td)
            for tag_b, bad_b, inj_rc in (("contra", b"go_only=false\n", "0"), ("nul", b"go_only=true\x00\n", "0"), ("nolf", b"go_only=true", "0"), ("rc1", b"go_only=true\n", "1")):
                before_n = len(_read_jsonl(obs_log))
                extra_b = {"PATH": f"{obs_bin}:{os.environ['PATH']}", "OBS_SEL_WRAP": "1", "OBS_LOG": str(obs_log), "OBS_INJECT_BYTES_HEX": bad_b.hex(), "OBS_INJECT_RC": inj_rc}
                _, _, p_fci, kv_fci, p_fcov, kv_fcov = self._run_pr_policy_and_cov(td, repo, installed_j1, h_g, tag_b, **extra_b)
                recs_b = _read_jsonl(obs_log)[before_n:]
                self.assertEqual((p_fci.returncode != 0, kv_fci, p_fcov.returncode != 0, kv_fcov, len(recs_b)), (True, {}, True, {}, 2), tag_b)
            mutants = []
            for label, fn in (("rm_j", lambda: (_git(repo, "rm", "-q", GENESIS_J), _git(repo, "commit", "-m", "rm j"))), ("mode_j1", lambda: _commit_mode_change(repo, GENESIS_J, "100755", "j1 755")), ("rm_cmod", lambda: (_git(repo, "rm", "-q", "conformance/go.mod"), _git(repo, "commit", "-m", "rm cmod"))), ("rm_gmod", lambda: (_git(repo, "rm", "-q", "clients/go/go.mod"), _git(repo, "commit", "-m", "rm gmod"))), ("nested", lambda: _commit_bytes(repo, {"clients/go/sub/go.mod": b"module sub\n"}, "nested")), ("gowork", lambda: _commit_bytes(repo, {"go.work": b"go 1.27\n"}, "gowork")), ("nonreg", lambda: _commit_symlink(repo, "clients/go/node/link.go", "target.go", "link")), ("rust_h", lambda: _commit_bytes(repo, {RUST_TARGET_SCHED: (repo / RUST_TARGET_SCHED).read_bytes() + b"\n"}, "rust h"))):
                _git(repo, "checkout", "--detach", "-q", h_g)
                fn()
                mutants.append((label, _git(repo, "rev-parse", "HEAD")))
            for label, bad_h in mutants:
                p_pr, out_pr = self._run_local_cli(td, repo, installed_j1, bad_h, f"id_{label}_pr", event_name="pull_request")
                p_lc, out_lc = self._run_local_cli(td, repo, installed_j1, bad_h, f"id_{label}_lc", event_name="local_candidate")
                self.assertEqual((p_pr.returncode, out_pr, p_lc.returncode, out_lc), (1, b"", 1, b""), label)
            self._check_installed_rust_and_lookup_faults(td, repo, base_j0, installed_j1, h_g)

    def test_installed_copy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            rust_copy = _commit_bytes(repo, {"clients/go/copy.go": (repo / "clients/rust/Cargo.toml").read_bytes()}, "copy rust")
            r_recs, r_err = rel_subject.parse_name_status_records(self._git_diff_raw(repo, installed_j1, rust_copy).stdout)
            self.assertEqual((r_err, r_recs, _git(repo, "rev-parse", f"{rust_copy}:clients/rust"), _git(repo, "rev-parse", f"{rust_copy}:{GENESIS_J}")), (None, [("C100", ("clients/rust/Cargo.toml", "clients/go/copy.go"))], PIN_R, PIN_J1))
            dec_rc = rel_subject.decide_go_route("pull_request", installed_j1, rust_copy, self._repo_runner(repo), lambda p: (repo / p).exists())
            self.assertEqual((dec_rc.valid, dec_rc.go_only), (False, False))
            p_rpr, out_rpr = self._run_local_cli(td, repo, installed_j1, rust_copy, "rc_pr", event_name="pull_request")
            p_rlc, out_rlc = self._run_local_cli(td, repo, installed_j1, rust_copy, "rc_lc", event_name="local_candidate")
            p_rpci, kv_rpci, p_rpcov, kv_rpcov = self._run_push_pair(td, repo, installed_j1, rust_copy, "rc_push")
            self.assertEqual((p_rpr.returncode, out_rpr, p_rlc.returncode, out_rlc, p_rpci.returncode != 0, kv_rpci, p_rpcov.returncode != 0, kv_rpcov), (1, b"", 1, b"", True, {}, True, {}))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            go_copy = _commit_bytes(repo, {"clients/go/copy.go": (repo / GENESIS_G).read_bytes()}, "copy go")
            g_recs, g_err = rel_subject.parse_name_status_records(self._git_diff_raw(repo, installed_j1, go_copy).stdout)
            dec_gc = rel_subject.decide_go_route("pull_request", installed_j1, go_copy, self._repo_runner(repo), lambda p: (repo / p).exists())
            self.assertEqual((g_err, g_recs, _git(repo, "rev-parse", f"{go_copy}:clients/rust"), _git(repo, "rev-parse", f"{go_copy}:{GENESIS_J}"), dec_gc.valid, dec_gc.go_only, dec_gc.path_count), (None, [("C100", (GENESIS_G, "clients/go/copy.go"))], PIN_R, PIN_J1, True, True, 2))
            p_gpr, out_gpr = self._run_local_cli(td, repo, installed_j1, go_copy, "gc_pr", event_name="pull_request")
            p_glc, out_glc = self._run_local_cli(td, repo, installed_j1, go_copy, "gc_lc", event_name="local_candidate")
            ev_g, ci_h_g, p_gci, kv_gci, p_gcov, kv_gcov = self._run_pr_policy_and_cov(td, repo, installed_j1, go_copy, "gc_wf")
            p_gpci, kv_gpci, p_gpcov, kv_gpcov = self._run_push_pair(td, repo, installed_j1, go_copy, "gc_push")
            self.assertEqual(p_gci.returncode, 0, p_gci.stderr)
            self.assertEqual(p_gcov.returncode, 0, p_gcov.stderr)
            self.assertEqual(p_gpci.returncode, 0, p_gpci.stderr)
            self.assertEqual(p_gpcov.returncode, 0, p_gpcov.stderr)
            self.assertEqual((p_gpr.returncode, out_gpr, p_glc.returncode, out_glc, ci_h_g, _route_tuple(kv_gci), _route_tuple(kv_gcov), _route_tuple(kv_gpci), _route_tuple(kv_gpcov)), (0, b"go_only=true\n", 0, b"go_only=true\n", go_copy, ("true", installed_j1, go_copy, ev_g), ("true", installed_j1, go_copy, ev_g), ("true", installed_j1, go_copy, go_copy), ("true", installed_j1, go_copy, go_copy)))

    def test_nightly_route(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            proc, calls = self._run_fips_case(td, repo, installed_j1, event_name="schedule")
            self.assertEqual((proc.returncode, len(calls)), (0, 4), proc.stderr + proc.stdout)
            want_argvs = [
                ["--", "scripts/crypto/openssl/fips-preflight.sh"],
                ["--", "bash", "-lc", 'cd clients/go && go test ./consensus -run "TestVerifySig_(FIPSReadyModeValid|FIPSOnlyModeValidOrSkip|OpenSSLBackendErrorMapsToSigInvalid)$" -count=1'],
                ["--", "bash", "-lc", "cd clients/rust && cargo test -p rubin-consensus verify_sig_openssl::tests::"],
                ["--go", "--", "python3", "conformance/runner/run_cv_bundle.py", "--go-only", "--only-gates", "CV-SIG", "CV-HTLC", "CV-HTLC-ORDERING"],
            ]
            self.assertEqual([c["argv"] for c in calls], want_argvs)
            self.assertEqual((calls[3]["fips_mode"], calls[3]["skip_guard"] in ("", "0")), ("only", True))
            art = repo / "artifacts/fips-nightly"
            stab = json.loads((art / "stability.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite)
            self.assertEqual(((art / "status.tsv").read_text(encoding="utf-8").splitlines(), [((art / f"{n}.log").is_file()) for n in FIPS_CHECK_NAMES], (art / "triage.md").is_file(), stab["checks_total"], stab["checks_passed"], stab["checks_failed"], stab["lane_success"], stab["run_id"], stab["run_attempt"]), ([f"{n}\t0" for n in FIPS_CHECK_NAMES], [True] * 4, True, 4, 4, 0, 1, "90123", "2"))
            self.assertEqual(_step_by_name(self.fips_doc, "fips-only-smoke", "Upload FIPS-only nightly artifacts").get("if"), "always()")
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            p_rm, c_rm = self._run_fips_case(td, repo, readme_j1, event_name="workflow_dispatch")
            self.assertEqual((p_rm.returncode, len(c_rm)), (0, 4), p_rm.stderr + p_rm.stdout)
            self.assertEqual(c_rm[3]["argv"][:5], ["--go", "--", "python3", "conformance/runner/run_cv_bundle.py", "--go-only"])
            _git(repo, "branch", "-f", "j1-head", installed_j1)
            shallow = Path(td) / "shallow"
            _git(Path(td), "clone", "--depth", "1", "--branch", "j1-head", f"file://{repo}", str(shallow))
            p_sh, c_sh = self._run_fips_case(td, shallow, installed_j1, event_name="schedule")
            self.assertEqual((p_sh.returncode, len(c_sh)), (0, 4), p_sh.stderr + p_sh.stdout)
            self.assertEqual((_git(shallow, "rev-list", "--count", "HEAD"), c_sh[3]["argv"][4]), ("1", "--go-only"))
            p_fk, c_fk = self._run_fips_case(td, repo, readme_j1, event_name="workflow_dispatch", repo_name="fork/rubin-protocol", extra_env={"RUBIN_GO_ONLY": "1"})
            p_nm, c_nm = self._run_fips_case(td, repo, readme_j1, event_name="workflow_dispatch", ref="refs/heads/topic", extra_env={"RUBIN_GO_ONLY": "1"})
            self.assertEqual((p_fk.returncode, len(c_fk), p_nm.returncode, len(c_nm)), (0, 4, 0, 4), p_fk.stderr + p_nm.stderr)
            self.assertEqual(("--go-only" in c_fk[3]["argv"], "--go-only" in c_nm[3]["argv"]), (False, False))

    def test_nightly_selection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            proc, calls = self._run_fips_case(td, repo, installed_j1, event_name="schedule")
            self.assertEqual((proc.returncode, len(calls)), (0, 4), proc.stderr + proc.stdout)
            self.assertEqual(calls[3]["argv"][-4:], ["--only-gates", "CV-SIG", "CV-HTLC", "CV-HTLC-ORDERING"])

    def _assert_fips_go_calls_and_logs(self, repo: Path, calls: list[dict[str, object]], label: str) -> None:
        art = repo / "artifacts/fips-nightly"
        self.assertEqual(len(calls), 4, label)
        self.assertEqual(calls[3]["argv"], list(FIPS_GO_ARGV), label)
        self.assertEqual([(art / f"{n}.log").is_file() for n in FIPS_CHECK_NAMES], [True] * 4, label)

    def test_nightly_result(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            p4, calls4 = self._run_fips_case(td, repo, installed_j1, extra_env={"FIPS_STUB_RC_4": "7", "FIPS_STUB_CONF_OUT": f"{FIPS_GOOD_LINE}\n"})
            self._assert_fips_go_calls_and_logs(repo, calls4, "conformance_sig_lane")
            rows4 = (repo / "artifacts/fips-nightly/status.tsv").read_text(encoding="utf-8").splitlines()
            stab4 = json.loads((repo / "artifacts/fips-nightly/stability.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite)
            triage4 = (repo / "artifacts/fips-nightly/triage.md").read_text(encoding="utf-8")
            self.assertEqual((p4.returncode, rows4[3], stab4["checks_passed"], stab4["checks_failed"], stab4["lane_success"], "conformance_sig_lane: FAIL (rc=7)" in triage4), (1, "conformance_sig_lane\t7", 3, 1, 0, True))
            for idx, name in ((1, "fips_preflight"), (2, "go_verify_sig_smoke"), (3, "rust_verify_sig_smoke")):
                pi, callsi = self._run_fips_case(td, repo, installed_j1, extra_env={f"FIPS_STUB_RC_{idx}": "7"})
                self._assert_fips_go_calls_and_logs(repo, callsi, name)
                rowsi = (repo / "artifacts/fips-nightly/status.tsv").read_text(encoding="utf-8").splitlines()
                stabi = json.loads((repo / "artifacts/fips-nightly/stability.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite)
                triagei = (repo / "artifacts/fips-nightly/triage.md").read_text(encoding="utf-8")
                self.assertEqual((pi.returncode, rowsi[idx - 1], stabi["checks_passed"], stabi["checks_failed"], stabi["lane_success"], f"{name}: FAIL (rc=7)" in triagei), (1, f"{name}\t7", 3, 1, 0, True), name)

    def test_nightly_digest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            bad_outputs = (
                f"PASS: 35 vectors (go-only, sha256={FIPS_ROTATED_DIGEST})\n",
                "",
                f"PASS: 30 vectors (go-only, sha256={FIPS_SUBSET_DIGEST})\n",
                f"PASS: 30 vectors (go-only, sha256={FIPS_SUBSET_DIGEST})\n{FIPS_GOOD_LINE}\n",
                f"{FIPS_GOOD_LINE}\n{FIPS_GOOD_LINE}\n",
                f"{FIPS_GOOD_LINE}\nextra trailing junk\n",
            )
            for idx, out_txt in enumerate(bad_outputs):
                proc, calls = self._run_fips_case(td, repo, installed_j1, extra_env={"FIPS_STUB_CONF_OUT": out_txt})
                self._assert_fips_go_calls_and_logs(repo, calls, f"case {idx}")
                rows = (repo / "artifacts/fips-nightly/status.tsv").read_text(encoding="utf-8").splitlines()
                stab = json.loads((repo / "artifacts/fips-nightly/stability.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite)
                self.assertEqual((proc.returncode, rows[3] != "conformance_sig_lane\t0", stab["lane_success"]), (1, True, 0), f"case {idx}")

    def test_nightly_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            for tamper in ("dup_row2", "drop_row3", "swap_12", "extra_col", "leading_zero"):
                proc, calls = self._run_fips_case(td, repo, installed_j1, extra_env={"FIPS_STUB_TAMPER": tamper})
                self._assert_fips_go_calls_and_logs(repo, calls, tamper)
                stab = json.loads((repo / "artifacts/fips-nightly/stability.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite)
                self.assertEqual((proc.returncode, stab["lane_success"]), (1, 0), tamper)
            real_date = shutil.which("date")
            if real_date is None:
                self.fail("date executable not found on PATH")
            no_lf_bin = Path(td) / "no_lf_bin"
            want_status = "".join(f"{n}\t0\n" for n in FIPS_CHECK_NAMES).encode("ascii")
            date_lines = (
                f"#!{sys.executable}",
                "import os, pathlib, sys",
                'st = pathlib.Path("artifacts/fips-nightly/status.tsv")',
                "raw = st.read_bytes()",
                f"want = {want_status!r}",
                'if raw != want or not raw.endswith(b"conformance_sig_lane\\t0\\n"):',
                '    sys.stderr.write(f"unexpected status.tsv: {raw!r}\\n")',
                "    raise SystemExit(2)",
                'st.write_bytes(raw[:-2] + b"07")',
                f"os.execv({real_date!r}, [{real_date!r}, *sys.argv[1:]])",
            )
            _write_exec(no_lf_bin / "date", "\n".join(date_lines) + "\n")
            proc, calls = self._run_fips_case(td, repo, installed_j1, extra_env={"PATH": f"{no_lf_bin}:{os.environ['PATH']}"})
            self._assert_fips_go_calls_and_logs(repo, calls, "no_lf")
            self.assertEqual((repo / "artifacts/fips-nightly/status.tsv").read_bytes(), want_status[:-2] + b"07", "no_lf")
            stab = json.loads((repo / "artifacts/fips-nightly/stability.json").read_text(encoding="utf-8"), object_pairs_hook=_unique_json_pairs, parse_constant=_parse_finite, parse_float=_parse_finite)
            triage = (repo / "artifacts/fips-nightly/triage.md").read_text(encoding="utf-8")
            self.assertEqual((proc.returncode, stab["checks_total"], stab["checks_passed"], stab["checks_failed"], stab["lane_success"], "status.tsv framing error" in triage), (1, 4, 0, 4, 0, True), "no_lf")

    def test_nightly_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, base_j0, restored_j0 = h["repo"], str(h["base_j0"]), str(h["restored_j0"])
            for sha, ev in ((restored_j0, "schedule"), (restored_j0, "workflow_dispatch"), (base_j0, "schedule")):
                _git(repo, "checkout", "--detach", "-q", sha)
                proc, calls = self._run_fips_case(td, repo, sha, event_name=ev, extra_env={"RUBIN_GO_ONLY": "1"})
                self.assertEqual((proc.returncode, len(calls)), (0, 4), proc.stderr + proc.stdout)
                self.assertEqual(calls[3]["argv"], ["--", "python3", "conformance/runner/run_cv_bundle.py", "--only-gates", "CV-SIG", "CV-HTLC", "CV-HTLC-ORDERING"], proc.stderr + proc.stdout)

    def test_nightly_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1, j1 = h["repo"], str(h["installed_j1"]), h["j1"]
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            bad_r = _commit_bytes(repo, {RUST_TARGET_SCHED: (repo / RUST_TARGET_SCHED).read_bytes() + b"\n"}, "bad r")
            p_r, c_r = self._run_fips_case(td, repo, bad_r)
            self.assertEqual((p_r.returncode != 0, c_r, (repo / "artifacts").exists()), (True, [], False))
            for label, fn in (("rm_j", lambda: (_git(repo, "rm", "-q", GENESIS_J), _git(repo, "commit", "-m", "rm j"))), ("unk_j", lambda: _commit_bytes(repo, {GENESIS_J: j1[:-1] + b" \n"}, "unk j")), ("sym_j", lambda: _commit_symlink(repo, GENESIS_J, "other.json", "sym j")), ("mode_j1", lambda: _commit_mode_change(repo, GENESIS_J, "100755", "j1 755"))):
                _git(repo, "checkout", "--detach", "-q", installed_j1)
                fn()
                bh = _git(repo, "rev-parse", "HEAD")
                pb, cb = self._run_fips_case(td, repo, bh)
                self.assertEqual((pb.returncode != 0, cb, (repo / "artifacts").exists()), (True, [], False), label)
            obs_bin, obs_log = _make_obs_python_bin(td)
            obs_log.write_text("", encoding="utf-8")
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            fake_sel = (
                b"#!/usr/bin/env python3\nimport os, pathlib\n"
                b"m = os.environ.get('FAKE_SEL_MARKER')\n"
                b"if m: pathlib.Path(m).write_text('ran\\n', encoding='utf-8')\n"
                b"pathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('go_only=true\\n', encoding='utf-8')\n"
            )
            obs_env = {"PATH": f"{obs_bin}:{os.environ['PATH']}", "OBS_SEL_WRAP": "1", "OBS_LOG": str(obs_log)}
            m_reg, m_sym = Path(td) / "nightly_reg.marker", Path(td) / "nightly_sym.marker"
            reg_sel = _commit_bytes(repo, {"tools/ci_test_relevance.py": fake_sel}, "reg fake")
            p_reg, c_reg = self._run_fips_case(td, repo, reg_sel, extra_env={**obs_env, "FAKE_SEL_MARKER": str(m_reg)})
            n_after_reg = len(_read_jsonl(obs_log))
            sym_sel = _commit_mode_change(repo, "tools/ci_test_relevance.py", "120000", "sym fake")
            p_sym, c_sym = self._run_fips_case(td, repo, sym_sel, extra_env={**obs_env, "FAKE_SEL_MARKER": str(m_sym)})
            self.assertEqual((p_reg.returncode, len(c_reg)), (0, 4), p_reg.stderr + p_reg.stdout)
            self.assertEqual(("--go-only" in c_reg[3]["argv"], m_reg.is_file(), n_after_reg, p_sym.returncode != 0, c_sym, m_sym.exists(), len(_read_jsonl(obs_log)), (repo / "artifacts").exists()), (True, True, 1, True, [], False, n_after_reg, False))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            for raw, rc in ((b"go_only=true\x00\n", "0"), (b"go_only=true", "0"), (b"go_only=true\n", "1")):
                before_o = len(_read_jsonl(obs_log))
                p_o, c_o = self._run_fips_case(td, repo, installed_j1, extra_env={**obs_env, "OBS_INJECT_BYTES_HEX": raw.hex(), "OBS_INJECT_RC": rc})
                self.assertEqual((p_o.returncode != 0, c_o, len(_read_jsonl(obs_log)) - before_o, (repo / "artifacts").exists()), (True, [], 1, False))
            fail_git = Path(td) / "fail_fips_git"
            _write_exec(fail_git / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "ls-tree" && "${{5:-}}" == "{GENESIS_J}" ]]; then exit 128; fi\nexec "{shutil.which("git")}" "$@"\n')
            p_fg, c_fg = self._run_fips_case(td, repo, installed_j1, extra_env={"PATH": f"{fail_git}:{os.environ['PATH']}"})
            self.assertEqual((p_fg.returncode != 0, c_fg, (repo / "artifacts").exists()), (True, [], False))

    def test_installed_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            ev_sha = _make_event_commit(repo, installed_j1, readme_j1, "ev ia")
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            meta = {"GO_ONLY": "true", "BASE_SHA": installed_j1, "HEAD_SHA": readme_j1, "EVENT_SHA": ev_sha, "RUN_ID": "83003", "RUN_ATTEMPT": "1"}
            p_bad = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, cargo_hit=False, installed=True, step_overrides={"security_ai": {"install_cargo_audit": "skipped"}}))
            self.assertEqual((p_bad.returncode, "install_cargo_audit" in p_bad.stderr), (1, True), p_bad.stderr)
            for hit in (False, True):
                p_ok = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_formal=True, run_test=True, cargo_hit=hit, installed=True))
                self.assertEqual(p_ok.returncode, 0, p_ok.stderr)

    def test_installed_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, installed_j1 = h["repo"], str(h["installed_j1"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            base_ren = _commit_bytes(repo, {f"clients/go/node/d{i}.go": f"package node\nfunc d{i}() int {{ return {i * 111111} }}\n".encode() for i in (1, 2, 3)}, "seed d1..d3")
            _git(repo, "rm", "-q", "clients/go/node/d1.go", "clients/go/node/d2.go", "clients/go/node/d3.go")
            head_ren = _commit_bytes(repo, {f"clients/go/node/n{i}.go": f"package node\nfunc n{i}() int {{ return {i * 111111 + 1} }}\n".encode() for i in (1, 2, 3)}, "replace n1..n3")
            _git(repo, "config", "diff.renameLimit", "1")
            self.assertTrue(rel_subject._diff_had_incomplete_detection(self._git_diff_raw(repo, base_ren, head_ren).stderr))
            dec_low = rel_subject.decide_go_route("pull_request", base_ren, head_ren, self._repo_runner(repo), lambda p: (repo / p).exists())
            self.assertEqual((dec_low.valid, dec_low.go_only), (False, False))
            p_low_pr, out_low_pr = self._run_local_cli(td, repo, base_ren, head_ren, "low_pr", event_name="pull_request")
            p_low_lc, out_low_lc = self._run_local_cli(td, repo, base_ren, head_ren, "low_lc", event_name="local_candidate")
            p_lci, kv_lci, p_lcov, kv_lcov = self._run_push_pair(td, repo, base_ren, head_ren, "low_push")
            self.assertEqual((p_low_pr.returncode, out_low_pr, p_low_lc.returncode, out_low_lc, p_lci.returncode != 0, kv_lci, p_lcov.returncode != 0, kv_lcov), (1, b"", 1, b"", True, {}, True, {}))
            _git(repo, "config", "diff.renameLimit", "100")
            self.assertFalse(rel_subject._diff_had_incomplete_detection(self._git_diff_raw(repo, base_ren, head_ren).stderr))
            p_hi_pr, out_hi_pr = self._run_local_cli(td, repo, base_ren, head_ren, "hi_pr", event_name="pull_request")
            p_hi_lc, out_hi_lc = self._run_local_cli(td, repo, base_ren, head_ren, "hi_lc", event_name="local_candidate")
            p_hci, kv_hci, p_hcov, kv_hcov = self._run_push_pair(td, repo, base_ren, head_ren, "hi_push")
            self.assertEqual(p_hci.returncode, 0, p_hci.stderr)
            self.assertEqual(p_hcov.returncode, 0, p_hcov.stderr)
            self.assertEqual((p_hi_pr.returncode, out_hi_pr, p_hi_lc.returncode, out_hi_lc, _route_tuple(kv_hci), _route_tuple(kv_hcov)), (0, b"go_only=true\n", 0, b"go_only=true\n", ("true", base_ren, head_ren, head_ren), ("true", base_ren, head_ren, head_ren)))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            empty_h = _git(repo, "commit-tree", _git(repo, "rev-parse", f"{installed_j1}^{{tree}}"), "-p", installed_j1, "-m", "empty child")
            p_epr, out_epr = self._run_local_cli(td, repo, installed_j1, empty_h, "emp_pr", event_name="pull_request")
            p_elc, out_elc = self._run_local_cli(td, repo, installed_j1, empty_h, "emp_lc", event_name="local_candidate")
            p_eci, kv_eci, p_ecov, kv_ecov = self._run_push_pair(td, repo, installed_j1, empty_h, "emp_push")
            self.assertEqual((p_epr.returncode, out_epr, p_elc.returncode, out_elc, p_eci.returncode != 0, kv_eci, p_ecov.returncode != 0, kv_ecov), (1, b"", 1, b"", True, {}, True, {}))

    def test_nightly_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td, extra_files={"scripts/dev-env.sh": _fips_dev_env_bytes()}, exec_paths={"scripts/dev-env.sh"})
            repo, installed_j1, readme_j1 = h["repo"], str(h["installed_j1"]), str(h["readme_j1"])
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            proc, calls = self._run_fips_case(td, repo, installed_j1, event_name="schedule")
            self.assertEqual((proc.returncode != 0, calls, (repo / "artifacts").exists()), (True, [], False))


def _setup_cov_ws(td: str) -> tuple[Path, Path, Path, Path]:
    ws, stub_bin, log = Path(td) / "ws", Path(td) / "bin", Path(td) / "calls.log"
    (ws / "clients" / "go").mkdir(parents=True)
    (ws / "clients" / "rust").mkdir(parents=True)
    sentinel = ws / "clients" / "rust" / "lcov.info"
    sentinel.write_text("SF:sentinel.rs\nend_of_record\n", encoding="utf-8")
    _write_exec(stub_bin / "go", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "GO|%s\\n" "$*" >> "$STUB_LOG"\nif [[ "${1:-}" == "list" ]]; then if [[ -n "${STUB_GO_LIST_OUT+x}" ]]; then printf "%s\\n" "$STUB_GO_LIST_OUT"; else printf "%s\\n" github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/cmd/extra; fi; [[ "${STUB_GO_LIST_RC:-0}" == "0" ]] || exit "${STUB_GO_LIST_RC}"; exit 0; fi\nprof=""\nfor arg in "$@"; do case "$arg" in -coverprofile=*) prof="${arg#-coverprofile=}" ;; esac; done\nif [[ -n "$prof" && -n "${STUB_GO_PROFILE+x}" ]]; then printf "%s" "$STUB_GO_PROFILE" > "$prof"; fi\n[[ "${STUB_GO_TEST_RC:-0}" == "0" ]] || exit "${STUB_GO_TEST_RC}"\nif [[ -n "$prof" && -z "${STUB_GO_PROFILE+x}" ]]; then printf "mode: set\\ngithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus/tx.go:30.1,35.2 4 3\\ngithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/mdbx_fixture_cgo.go:10.1,12.2 1 1\\ngithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/reader.go:20.1,25.2 2 1\\n" > "$prof"; fi\nif [[ -n "${STUB_MKDIR_TARGET:-}" ]]; then mkdir -p "$STUB_MKDIR_TARGET"; fi\n')
    _write_exec(stub_bin / "cargo", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "CARGO|%s\\n" "$*" >> "$STUB_LOG"\nout_dir=""\nwhile [[ $# -gt 0 ]]; do if [[ "$1" == "--output-dir" ]]; then out_dir="$2"; shift 2; else shift; fi; done\nprintf "SF:clients/rust/lib.rs\\nDA:1,1\\nend_of_record\\n" > "${out_dir}/lcov.info"\n')
    return ws, stub_bin, log, sentinel


def _run_cov_script(ws: Path, stub_bin: Path, log: Path, extra_env: dict[str, str], args: tuple[str, ...] | None = None, script: Path = COVERAGE_SCRIPT, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {**{k: v for k, v in os.environ.items() if k not in {"RUBIN_GO_ONLY", "GO_COVER_OUT", "RUST_LCOV_OUT"}}, "PATH": f"{stub_bin}:{os.environ['PATH']}", "STUB_LOG": str(log), **extra_env}
    return subprocess.run(["bash", str(script), *(args if args is not None else (str(ws),))], cwd=cwd or ws, env=env, capture_output=True, text=True, check=False)


class GoCiCoverageCutoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cov_doc = _load_yaml(COVERAGE_WORKFLOW) if yaml else {}

    def test_coverage_script_go_only_filters_and_keeps_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, sentinel = _setup_cov_ws(td)
            go_out, ws_script, default_go = Path(td) / "private" / "go-only.out", ws / "scripts" / "run-codacy-coverage.sh", ws / "clients" / "go" / "coverage.out"
            proc = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)})
            text, calls = go_out.read_text(encoding="utf-8"), log.read_text(encoding="utf-8")
            self.assertEqual((proc.returncode, f"go coverage: {go_out}" in proc.stdout, "rust lcov:" in proc.stdout, text, sentinel.read_text(encoding="utf-8"), "CARGO|" in calls, "GO|list -tags=rubin_mdbx_fixture ./..." in calls, "GO|test -tags=rubin_mdbx_fixture -timeout=30m -coverprofile=" in calls, "./cmd/rubin-node" in calls, "./cmd/rubin-txgen" in calls, "cmd/extra" in calls), (0, True, False, VALID_GO_COV, "SF:sentinel.rs\nend_of_record\n", False, True, True, True, True, False), proc.stderr)
            _write_exec(ws_script, COVERAGE_SCRIPT.read_text(encoding="utf-8"))
            p0 = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1"}, args=(), script=ws_script)
            t0 = default_go.read_text(encoding="utf-8") if default_go.is_file() else ""
            self.assertEqual((p0.returncode, t0, sentinel.read_text(encoding="utf-8")), (0, VALID_GO_COV, "SF:sentinel.rs\nend_of_record\n"), p0.stderr)
            default_go.unlink()
            p_emp = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": "", "RUST_LCOV_OUT": "", "CDPATH": "."}, args=(), script=Path("scripts/run-codacy-coverage.sh"))
            self.assertEqual((p_emp.returncode, default_go.read_text(encoding="utf-8") if default_go.is_file() else "", sentinel.read_text(encoding="utf-8")), (0, VALID_GO_COV, "SF:sentinel.rs\nend_of_record\n"), p_emp.stderr)
            default_go.unlink()
            trap_dir = Path(td) / "trap_cdpath"
            (trap_dir / ws.name / "clients" / "go").mkdir(parents=True)
            p_cdp = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "CDPATH": f"{trap_dir}:."}, args=(ws.name,), script=ws_script, cwd=Path(td))
            self.assertEqual((p_cdp.returncode, default_go.read_text(encoding="utf-8") if default_go.is_file() else "", (trap_dir / ws.name / "clients" / "go" / "coverage.out").exists()), (0, VALID_GO_COV, False), p_cdp.stderr)
            default_go.unlink()
            shutil.rmtree(ws / "clients" / "rust")
            self.assertEqual((_run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1"}).returncode, default_go.is_file(), (ws / "clients" / "rust").exists()), (0, True, False))

    def test_coverage_script_failure_and_bad_args_preserve_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, sentinel = _setup_cov_ws(td)
            go_out, dir_race, bad_sed_bin = Path(td) / "go.out", Path(td) / "race" / "go.out", Path(td) / "bad_sed"
            _write_exec(bad_sed_bin / "sed", '#!/usr/bin/env python3\nimport pathlib, sys\nfor ln in pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").splitlines(True):\n    if "mdbx_fixture_cgo.go:" not in ln:\n        sys.stdout.write(ln.replace(" 4 3", " 4 0"))\n')
            fail_cases = (({"STUB_GO_LIST_RC": "1"}, "ERROR: go list failed", True), ({"STUB_GO_LIST_OUT": "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/cmd/only"}, "ERROR: go list returned no eligible library packages", True), ({"STUB_GO_TEST_RC": "1", "STUB_GO_PROFILE": "mode: set\npartial:1.1,1.2 1 1\n"}, "ERROR: go test coverage run failed", False),
                ({"STUB_GO_PROFILE": f"mode: set\n{COV_FIXTURE_ROW}\n"}, "ERROR: filtered Go coverage profile has no data rows", False), ({"STUB_GO_PROFILE": "SF:clients/rust/lib.rs\nDA:1,1\nend_of_record\n"}, "ERROR: filtered Go coverage profile missing mode header", False), ({"STUB_GO_PROFILE": f"mode: set\n{COV_CONSENSUS_ROW}\n"}, "ERROR: filtered Go coverage profile missing production internal/mdbx rows", False),
                ({"STUB_GO_PROFILE": f"mode: set\n{COV_CONSENSUS_ROW}\n{COV_FIXTURE_ROW}\n"}, "ERROR: filtered Go coverage profile missing production internal/mdbx rows", False), ({"STUB_GO_PROFILE": f"mode: set\n{COV_CONSENSUS_ROW}\n{COV_MDBX_TEST_ROW}\n"}, "ERROR: filtered Go coverage profile missing production internal/mdbx rows", False), ({"PATH": f"{bad_sed_bin}:{stub_bin}:{os.environ['PATH']}"}, "ERROR: filtered Go coverage profile altered non-fixture rows or counters", False))
            for idx, (extra, want_err, forbid_test) in enumerate(fail_cases):
                with self.subTest(fail_cov=idx):
                    go_out.write_text("mode: set\nstale:1.1,1.2 1 1\n", encoding="utf-8")
                    log.write_text("", encoding="utf-8")
                    proc = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out), **extra})
                    self.assertEqual((proc.returncode != 0, want_err in proc.stderr, go_out.exists(), forbid_test and ("GO|test" in log.read_text(encoding="utf-8"))), (True, True, False, False))
            proc_dr = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(dir_race), "STUB_MKDIR_TARGET": str(dir_race)})
            self.assertEqual((proc_dr.returncode != 0, dir_race.is_dir(), list(dir_race.iterdir()), [p.name for p in dir_race.parent.iterdir()]), (True, True, [], ["go.out"]))
            link_out, alias_rust, go_link, custom_dir = Path(td) / "link.out", Path(td) / "alias_rust", ws / "clients" / "go" / "link.out", Path(td) / "custom"
            custom_dir.mkdir()
            custom_rust, custom_inter, default_go = custom_dir / "rust.info", custom_dir / "lcov.info", ws / "clients" / "go" / "coverage.out"
            for p, txt in ((go_out, "keep\n"), (custom_rust, "keep_rust\n"), (custom_inter, "keep_inter\n"), (default_go, "keep_default\n")):
                p.write_text(txt, encoding="utf-8")
            for lnk, tgt in ((link_out, go_out), (go_link, go_out), (alias_rust, ws / "clients" / "rust")):
                lnk.symlink_to(tgt)
            bad_inv = (({"RUBIN_GO_ONLY": "2", "GO_COVER_OUT": str(go_out)}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)}, (str(ws), "extra")), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)}, ("",)), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)}, ("--bad",)), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)}, (str(Path(td) / "missing_repo"),)), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(link_out)}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(sentinel)}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(alias_rust / "lcov.info")}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(ws / "clients" / "rust" / "newdir" / ".." / "lcov.info")}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(ws / "clients" / "go" / "newdir" / ".." / "link.out")}, None), ({"RUBIN_GO_ONLY": "1", "RUST_LCOV_OUT": str(custom_rust), "GO_COVER_OUT": str(custom_rust)}, None), ({"RUBIN_GO_ONLY": "1", "RUST_LCOV_OUT": str(custom_rust), "GO_COVER_OUT": str(custom_inter)}, None))
            for idx, (extra_env, args) in enumerate(bad_inv):
                with self.subTest(bad_cov=idx):
                    log.write_text("", encoding="utf-8")
                    self.assertEqual((_run_cov_script(ws, stub_bin, log, extra_env, args).returncode, go_out.read_text(encoding="utf-8"), sentinel.read_text(encoding="utf-8"), custom_rust.read_text(encoding="utf-8"), custom_inter.read_text(encoding="utf-8"), go_link.is_symlink(), (ws / "clients" / "rust" / "newdir").exists(), (ws / "clients" / "go" / "newdir").exists(), log.read_text(encoding="utf-8")), (2, "keep\n", "SF:sentinel.rs\nend_of_record\n", "keep_rust\n", "keep_inter\n", True, False, False, ""))
            for lnk, tgt, extra_env, kept_p, kept_t in ((sentinel, default_go, {"RUBIN_GO_ONLY": "1"}, default_go, "keep_default\n"), (custom_inter, go_out, {"RUBIN_GO_ONLY": "1", "RUST_LCOV_OUT": str(custom_rust), "GO_COVER_OUT": str(go_out)}, go_out, "keep\n"), (sentinel, ws / "clients" / "go" / "missing.out", {"RUBIN_GO_ONLY": "1"}, default_go, "keep_default\n"), (custom_rust, go_out, {"RUBIN_GO_ONLY": "1", "RUST_LCOV_OUT": str(custom_dir / "newdir" / ".." / "rust.info"), "GO_COVER_OUT": str(go_out)}, go_out, "keep\n")):
                lnk.unlink()
                lnk.symlink_to(tgt)
                log.write_text("", encoding="utf-8")
                proc_sl = _run_cov_script(ws, stub_bin, log, extra_env)
                self.assertEqual((proc_sl.returncode, "ERROR:" in proc_sl.stderr, kept_p.read_text(encoding="utf-8"), lnk.is_symlink(), (custom_dir / "newdir").exists(), log.read_text(encoding="utf-8")), (2, True, kept_t, True, False, ""))
                lnk.unlink()
                lnk.write_text("restored\n", encoding="utf-8")

    def test_coverage_script_dual_runs_both_and_rejects_alias(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, _ = _setup_cov_ws(td)
            out_d = Path(td) / "out"
            go_out, rust_out, inter_out = out_d / "go.out", out_d / "rust.info", out_d / "lcov.info"
            proc = _run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(go_out), "RUST_LCOV_OUT": str(rust_out)})
            calls, go_before, rust_want = log.read_text(encoding="utf-8"), go_out.read_text(encoding="utf-8"), "SF:clients/rust/lib.rs\nDA:1,1\nend_of_record\n"
            self.assertEqual((proc.returncode, f"go coverage: {go_out}" in proc.stdout, f"rust lcov: {rust_out}" in proc.stdout, "internal/mdbx/reader.go:20.1,25.2 2 1" in go_before, rust_out.read_text(encoding="utf-8"), "GO|list -tags=rubin_mdbx_fixture ./..." in calls, "GO|test -tags=rubin_mdbx_fixture -timeout=30m -coverprofile=" in calls, "CARGO|tarpaulin" in calls), (0, True, True, True, rust_want, True, True, True), proc.stderr)
            log.write_text("", encoding="utf-8")
            self.assertEqual((_run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(rust_out), "RUST_LCOV_OUT": str(rust_out)}).returncode, rust_out.read_text(encoding="utf-8"), log.read_text(encoding="utf-8")), (2, rust_want, ""))
            inter_out.write_text("keep_inter\n", encoding="utf-8")
            log.write_text("", encoding="utf-8")
            self.assertEqual((_run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(inter_out), "RUST_LCOV_OUT": str(rust_out)}).returncode, inter_out.read_text(encoding="utf-8"), rust_out.read_text(encoding="utf-8"), log.read_text(encoding="utf-8")), (2, "keep_inter\n", rust_want, ""))
            inter_out.unlink()
            inter_out.symlink_to(go_out)
            for r_arg, want_err in ((rust_out, "Rust coverage intermediate destination:"), (out_d / "newdir" / ".." / "rust.info", "Rust coverage intermediate (resolved) destination:")):
                log.write_text("", encoding="utf-8")
                p_int = _run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(go_out), "RUST_LCOV_OUT": str(r_arg)})
                self.assertEqual((p_int.returncode, want_err in p_int.stderr, inter_out.is_symlink(), (out_d / "newdir").exists(), go_out.read_text(encoding="utf-8"), rust_out.read_text(encoding="utf-8"), log.read_text(encoding="utf-8")), (2, True, True, False, go_before, rust_want, ""), p_int.stderr)
            inter_out.unlink()
            keep_tgt, rust_link = Path(td) / "keep_rust_tgt.txt", out_d / "rust_link.info"
            keep_tgt.write_text("keep_tgt\n", encoding="utf-8")
            rust_link.symlink_to(keep_tgt)
            for r_arg, want_err in ((rust_link, "Rust coverage destination:"), (out_d / "newdir" / ".." / "rust_link.info", "Rust coverage (resolved) destination:")):
                log.write_text("", encoding="utf-8")
                p_lnk = _run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(go_out), "RUST_LCOV_OUT": str(r_arg)})
                self.assertEqual((p_lnk.returncode, want_err in p_lnk.stderr, keep_tgt.read_text(encoding="utf-8"), rust_link.is_symlink(), (out_d / "newdir").exists(), go_out.read_text(encoding="utf-8"), log.read_text(encoding="utf-8")), (2, True, "keep_tgt\n", True, False, go_before, ""), p_lnk.stderr)
            default_go, default_rust = ws / "clients" / "go" / "coverage.out", ws / "clients" / "rust" / "lcov.info"
            default_go.unlink(missing_ok=True)
            p_emp = _run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": "", "RUST_LCOV_OUT": "", "CDPATH": "."})
            self.assertEqual((p_emp.returncode, default_go.read_text(encoding="utf-8") if default_go.is_file() else "", default_rust.read_text(encoding="utf-8") if default_rust.is_file() else ""), (0, VALID_GO_COV, rust_want), p_emp.stderr)

    @_NEED_YAML
    def test_coverage_workflow_step_wiring_and_dual_guards(self) -> None:
        steps = self.cov_doc["jobs"]["coverage"]["steps"]
        rust_names = {"Resolve Rust cache identity", "Cache Cargo registry", "Cache Rust coverage target", "Cache cargo-tarpaulin", "Install cargo-tarpaulin"}
        gen_go, upload_go, report_go, final_go, probe_step = (_step_by_id(self.cov_doc, "coverage", sid) for sid in ("gen_go", "upload_go", "report_go", "final_go", "probe_go"))
        codacy_base = {"CODACY_API_TOKEN": "${{ secrets.CODACY_API_TOKEN }}", "CODACY_ORGANIZATION_PROVIDER": "gh", "CODACY_USERNAME": "${{ github.repository_owner }}", "CODACY_PROJECT_NAME": "rubin-protocol", "CODACY_COMMIT_UUID": "${{ steps.go_route.outputs.head_sha }}"}
        dual_if = "steps.go_route.outputs.go_only != 'true' && !(github.event_name == 'workflow_dispatch' && inputs.go_only_isolated_probe == true)"
        probe_in = self.cov_doc.get(True, self.cov_doc.get("on"))["workflow_dispatch"]["inputs"]["go_only_isolated_probe"]
        dual_path, probe_blob = _step_by_name(self.cov_doc, "coverage", "Upload coverage artifacts")["with"]["path"], json.dumps(probe_step, sort_keys=True)
        self.assertEqual(([s.get("if") for s in steps if (s.get("name") in rust_names) or str(s.get("uses", "")).startswith("dtolnay/rust-toolchain@")], [s.get("name") for s in (gen_go, upload_go, report_go, final_go)], gen_go.get("if"), gen_go["env"], upload_go.get("if"), _pinned_action(str(upload_go.get("uses"))), upload_go["with"], report_go.get("if"), report_go["env"], final_go.get("if"), final_go["env"], [_step_by_name(self.cov_doc, "coverage", n).get("if") for n in ("Generate coverage artifacts", "Upload coverage artifacts", "Upload to Codacy")], _step_by_id(self.cov_doc, "coverage", "go_route")["env"], "clients/go/coverage.out" in dual_path, "clients/rust/lcov.info" in dual_path, probe_in["type"], probe_in["required"], probe_in["default"], bool(probe_in.get("description")), probe_step.get("name"), probe_step.get("if"), probe_step.get("env"), "secrets." in probe_blob, "CODACY_API_TOKEN" in probe_blob), ([dual_if] * 6, ["Generate Go coverage profile", "Upload Go coverage artifact", "Report Go coverage to Codacy", "Finalize Go coverage on Codacy"], "steps.go_route.outputs.go_only == 'true'", {"EXPECTED_HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success'", "actions/upload-artifact", {"name": "codacy-coverage-${{ steps.go_route.outputs.head_sha }}-${{ github.run_id }}-${{ github.run_attempt }}", "path": "clients/go/coverage.out", "if-no-files-found": "error", "retention-days": 7}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success' && steps.upload_go.outcome == 'success'", {**codacy_base, "EXPECTED_GO_SHA256": "${{ steps.gen_go.outputs.go_sha256 }}"}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success' && steps.upload_go.outcome == 'success' && steps.report_go.outcome == 'success'", codacy_base, [dual_if] * 3, PUSH_ROUTE_ENV, True, True, "boolean", False, False, True, "Isolated Go coverage probe", "github.event_name == 'workflow_dispatch' && inputs.go_only_isolated_probe == true", None, False, False))

    @_NEED_YAML
    def test_coverage_workflow_route_and_gen_go_step(self) -> None:
        route_script, gen_script = _step_by_id(self.cov_doc, "coverage", "go_route")["run"], _step_by_id(self.cov_doc, "coverage", "gen_go")["run"]
        self.assertIn(LEGACY_SELECTOR_BLOB, route_script)
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            log, valid_cov, gen_out, drift_out = Path(td) / "gen.log", VALID_GO_COV, Path(td) / "gen.out", Path(td) / "drift.out"
            push_ov = {"EVENT_NAME": "push", "EVENT_REF": "refs/heads/main", "PUSH_BEFORE_SHA": head_mix, "PUSH_AFTER_SHA": merge_sha, "PUSH_CREATED_JSON": "false", "PUSH_DELETED_JSON": "false", "PUSH_FORCED_JSON": "false", "PR_HEAD_SHA": ""}
            for tag, co, ov, want_rt in (("go", head_go, {"PR_HEAD_SHA": head_go}, ("true", base_sha, head_go, merge_sha)), ("mix", head_mix, {"PR_HEAD_SHA": head_mix}, ("false", base_sha, head_mix, merge_sha)), ("push", merge_sha, push_ov, ("false", "", merge_sha, merge_sha))):
                _git(repo, "checkout", "--detach", "-q", co)
                out_f = Path(td) / f"{tag}.out"
                proc = _run_bash(route_script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_f), **ov))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((_route_tuple(_parse_kv_output(out_f)), merge_sha != head_go), (want_rt, True), proc.stderr)
            _git(repo, "checkout", "--detach", "-q", head_mix)
            self.assertEqual((_run_bash(route_script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, PR_HEAD_SHA=head_go, GITHUB_OUTPUT=str(drift_out))).returncode != 0, drift_out.exists()), (True, False))
            _git(repo, "checkout", "--detach", "-q", head_go)
            _write_exec(repo / "scripts" / "dev-env.sh", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "DEV_ENV|%s|%s|%s|%s|%s\\n" "${RUBIN_GO_ONLY:-UNSET}" "${RUBIN_P2P_INTEROP:-UNSET}" "${GO_COVER_OUT:-UNSET}" "${RUST_LCOV_OUT:-UNSET}" "$*" >> "$STUB_LOG"\nif [[ "${STUB_RC:-0}" != "0" ]]; then exit "${STUB_RC}"; fi\nif [[ "${STUB_SYMLINK:-0}" == "1" ]]; then rm -f clients/go/cov_real.out && mv -f clients/go/coverage.out clients/go/cov_real.out && ln -s cov_real.out clients/go/coverage.out; elif [[ -n "${STUB_COV+x}" ]]; then printf "%s" "$STUB_COV" > clients/go/coverage.out; else rm -f clients/go/coverage.out; fi\n')
            (repo / "scripts" / "run-codacy-coverage.sh").write_text("#!/usr/bin/env bash\nexit 99\n", encoding="utf-8")
            ambient_go = Path(td) / "ambient-go.out"
            gen_base = {**os.environ, "STUB_LOG": str(log), "STUB_SYMLINK": "0", "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1", "GO_COVER_OUT": str(ambient_go), "RUST_LCOV_OUT": str(Path(td) / "ambient-rust.info")}
            proc_gen = _run_bash(gen_script, cwd=repo, env={**gen_base, "EXPECTED_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(gen_out), "STUB_COV": valid_cov})
            self.assertEqual((proc_gen.returncode, log.read_text(encoding="utf-8").splitlines(), _parse_kv_output(gen_out)["go_sha256"] if gen_out.exists() else "", ambient_go.exists(), (repo / "clients" / "go" / "coverage.out").read_text(encoding="utf-8")), (0, ["DEV_ENV|UNSET|UNSET|UNSET|UNSET|--go -- scripts/run-codacy-coverage.sh"], hashlib.sha256(valid_cov.encode("utf-8")).hexdigest(), False, valid_cov), proc_gen.stderr)
            bad_gen = (({"EXPECTED_HEAD_SHA": head_go}, "missing or empty", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_COV": ""}, "missing or empty", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_SYMLINK": "1"}, "missing or empty", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_COV": "mode: set\n"}, "has no data rows", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_COV": "SF:clients/rust/lib.rs\nDA:1,1\nend_of_record\n"}, "invalid Go coverage header", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_COV": f"mode: set\n{COV_CONSENSUS_ROW}\n"}, "missing production internal/mdbx rows", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_COV": f"mode: set\n{COV_CONSENSUS_ROW}\n{COV_MDBX_TEST_ROW}\n"}, "missing production internal/mdbx rows", True), ({"EXPECTED_HEAD_SHA": head_go, "STUB_COV": f"{valid_cov}{COV_FIXTURE_ROW}\n"}, "contains tagged fixture rows", True), ({"EXPECTED_HEAD_SHA": head_mix, "STUB_COV": valid_cov}, "differs from", False), ({"EXPECTED_HEAD_SHA": "", "STUB_COV": valid_cov}, "differs from", False), ({"EXPECTED_HEAD_SHA": head_go, "STUB_RC": "1"}, "", True))
            cov_p = repo / "clients" / "go" / "coverage.out"
            for idx, (bad_env, needle, expect_call) in enumerate(bad_gen):
                cov_p.unlink(missing_ok=True)
                cov_p.write_text(valid_cov, encoding="utf-8")
                log.write_text("", encoding="utf-8")
                bad_out = Path(td) / f"bad_gen_{idx}.out"
                proc_bad = _run_bash(gen_script, cwd=repo, env={**gen_base, "GITHUB_OUTPUT": str(bad_out), **bad_env})
                self.assertEqual((proc_bad.returncode != 0, needle in proc_bad.stderr, bad_out.exists(), bool(log.read_text(encoding="utf-8"))), (True, True, False, expect_call), proc_bad.stderr)

    @_NEED_YAML
    def test_coverage_workflow_report_final_and_dual_dispatch(self) -> None:
        report_script, final_script, dual_script, dual_gen_s = _step_by_id(self.cov_doc, "coverage", "report_go")["run"], _step_by_id(self.cov_doc, "coverage", "final_go")["run"], _step_by_name(self.cov_doc, "coverage", "Upload to Codacy")["run"], _step_by_name(self.cov_doc, "coverage", "Generate coverage artifacts")["run"]
        head_sha, valid_cov = "a" * 40, VALID_GO_COV
        with tempfile.TemporaryDirectory() as td:
            ws, log, cov_target, tee_bin, tee_dir = Path(td) / "ws", Path(td) / "rep.log", Path(td) / "cov_target.out", Path(td) / "bin", Path(td) / "tee_logs"
            cov_file = ws / "clients" / "go" / "coverage.out"
            for sub in ("clients/go", "clients/rust"):
                (ws / sub).mkdir(parents=True)
            cov_file.write_text(valid_cov, encoding="utf-8")
            (ws / "clients" / "rust" / "lcov.info").write_text("SF:lib.rs\nDA:1,1\nend_of_record\n", encoding="utf-8")
            _write_exec(ws / "scripts" / "codacy-coverage-reporter.sh", '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$STUB_LOG"\nexit "${STUB_RC:-0}"\n')
            _write_exec(ws / "scripts" / "run-codacy-coverage.sh", '#!/usr/bin/env bash\nprintf "COV_DUAL|%s|%s|%s|%s\\n" "${RUBIN_GO_ONLY:-UNSET}" "${RUBIN_P2P_INTEROP:-UNSET}" "${GO_COVER_OUT:-UNSET}" "${RUST_LCOV_OUT:-UNSET}" >> "$STUB_LOG"\n')
            _write_exec(tee_bin / "tee", '#!/usr/bin/env bash\nmkdir -p "$STUB_TEE_DIR"\ncat > "$STUB_TEE_DIR/$(basename "$1")"\n')
            base_env = {**os.environ, "PATH": f"{tee_bin}:{os.environ['PATH']}", "STUB_TEE_DIR": str(tee_dir), "STUB_LOG": str(log), "CODACY_API_TOKEN": "tok", "CODACY_ORGANIZATION_PROVIDER": "gh", "CODACY_USERNAME": "2tbmz9y2xt-lang", "CODACY_PROJECT_NAME": "rubin-protocol", "CODACY_COMMIT_UUID": head_sha, "EXPECTED_GO_SHA256": hashlib.sha256(valid_cov.encode("utf-8")).hexdigest()}
            def run_rep(script: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
                log.write_text("", encoding="utf-8")
                return _run_bash(script, cwd=ws, env=env)
            self.assertEqual((run_rep(report_script, base_env).returncode, log.read_text(encoding="utf-8").splitlines(), run_rep(final_script, base_env).returncode, log.read_text(encoding="utf-8").splitlines()), (0, [f"report -a tok --organization-provider gh -u 2tbmz9y2xt-lang -p rubin-protocol --commit-uuid {head_sha} -r clients/go/coverage.out --force-coverage-parser go --partial"], 0, [f"final -a tok --organization-provider gh -u 2tbmz9y2xt-lang -p rubin-protocol --commit-uuid {head_sha}"]))
            for script, bads in ((report_script, ({"CODACY_API_TOKEN": ""}, {"CODACY_USERNAME": ""}, {"CODACY_PROJECT_NAME": ""}, {"CODACY_COMMIT_UUID": "bad"}, {"EXPECTED_GO_SHA256": "0" * 64})), (final_script, ({"CODACY_API_TOKEN": ""}, {"CODACY_USERNAME": ""}, {"CODACY_PROJECT_NAME": ""}, {"CODACY_COMMIT_UUID": "bad"}))):
                for bad in bads:
                    self.assertEqual((run_rep(script, {**base_env, **bad}).returncode != 0, log.read_text(encoding="utf-8")), (True, ""))
            cov_target.write_text(valid_cov, encoding="utf-8")
            cov_file.unlink()
            cov_file.symlink_to(cov_target)
            self.assertEqual((run_rep(report_script, base_env).returncode != 0, log.read_text(encoding="utf-8")), (True, ""))
            cov_file.unlink()
            bad_profs = (("mode: set\n", "no data rows"), (f"mode: set\n{COV_CONSENSUS_ROW}\n", "missing production internal/mdbx rows"), (f"mode: set\n{COV_CONSENSUS_ROW}\n{COV_MDBX_TEST_ROW}\n", "missing production internal/mdbx rows"), (f"{valid_cov}{COV_FIXTURE_ROW}\n", "contains tagged fixture rows"), (f"SF:clients/rust/lib.rs\n{COV_MDBX_ROW}\n", "missing mode header"))
            for bad_txt, needle in bad_profs:
                cov_file.write_text(bad_txt, encoding="utf-8")
                proc_hdr = run_rep(report_script, {**base_env, "EXPECTED_GO_SHA256": hashlib.sha256(bad_txt.encode("utf-8")).hexdigest()})
                self.assertEqual((proc_hdr.returncode != 0, log.read_text(encoding="utf-8"), needle in proc_hdr.stderr), (True, "", True), proc_hdr.stderr)
            cov_file.write_text(valid_cov, encoding="utf-8")
            self.assertEqual((run_rep(report_script, {**base_env, "STUB_RC": "1"}).returncode != 0, bool(log.read_text(encoding="utf-8")), run_rep(final_script, {**base_env, "STUB_RC": "1"}).returncode != 0, bool(log.read_text(encoding="utf-8"))), (True, True, True, True))
            self.assertEqual((run_rep(dual_script, base_env).returncode, "--force-coverage-parser go" in log.read_text(encoding="utf-8"), "--force-coverage-parser lcov" in log.read_text(encoding="utf-8"), "final " in log.read_text(encoding="utf-8"), all((tee_dir / n).is_file() for n in ("codacy_report_go.log", "codacy_report_rust.log", "codacy_final.log"))), (0, True, True, True, True))
            self.assertEqual((run_rep(dual_gen_s, {**base_env, "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1", "GO_COVER_OUT": str(Path(td) / "amb.out"), "RUST_LCOV_OUT": str(Path(td) / "amb.info")}).returncode, log.read_text(encoding="utf-8").strip()), (0, "COV_DUAL|UNSET|UNSET|UNSET|UNSET"))

    @_NEED_YAML
    def test_coverage_workflow_isolated_go_probe(self) -> None:
        probe_script = _step_by_id(self.cov_doc, "coverage", "probe_go")["run"]
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, sentinel = _setup_cov_ws(td)
            rtemp, rlink = Path(td).resolve() / "rtemp", Path(td).resolve() / "rlink"
            rtemp.mkdir()
            rlink.symlink_to(rtemp)
            _write_exec(ws / "scripts" / "run-codacy-coverage.sh", COVERAGE_SCRIPT.read_text(encoding="utf-8"))
            _write_exec(ws / "scripts" / "dev-env.sh", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "PROBE|%s|%s|%s|%s|%s\\n" "${RUBIN_GO_ONLY:-UNSET}" "${RUBIN_P2P_INTEROP:-UNSET}" "${GO_COVER_OUT:-UNSET}" "${RUST_LCOV_OUT:-UNSET}" "$*" >> "$STUB_LOG"\nif [[ "${STUB_RUN_REAL:-0}" == "1" ]]; then shift 2; RUBIN_GO_ONLY=1 exec "$@"; fi\n[[ "${STUB_RC:-0}" == "0" ]] || exit "${STUB_RC}"\nif [[ -n "${STUB_COV+x}" ]]; then printf "%s" "$STUB_COV" > "$GO_COVER_OUT"; fi\nif [[ "${STUB_TOUCH_CANON:-0}" == "1" ]]; then printf "%s" "${STUB_COV:-}" > clients/go/coverage.out; fi\n')
            base_env = {**{k: v for k, v in os.environ.items() if k not in {"RUBIN_GO_ONLY", "RUBIN_P2P_INTEROP", "GO_COVER_OUT", "RUST_LCOV_OUT"}}, "PATH": f"{stub_bin}:{os.environ['PATH']}", "STUB_LOG": str(log), "RUNNER_TEMP": str(rtemp)}
            probe_out, canon_out = rtemp / "go-only.out", ws / "clients" / "go" / "coverage.out"
            probe_out.write_text("stale\n", encoding="utf-8")
            canon_out.write_text("stale\n", encoding="utf-8")
            proc_ok = _run_bash(probe_script, cwd=ws, env={**base_env, "STUB_RUN_REAL": "1", "RUBIN_GO_ONLY": "2", "RUBIN_P2P_INTEROP": "1", "GO_COVER_OUT": str(ws / "ambient.out"), "RUST_LCOV_OUT": str(probe_out)})
            calls = log.read_text(encoding="utf-8")
            self.assertEqual((proc_ok.returncode, probe_out.read_text(encoding="utf-8"), canon_out.exists(), sentinel.read_text(encoding="utf-8"), "CARGO|" in calls, f"PROBE|UNSET|UNSET|{probe_out}|UNSET|--go -- scripts/run-codacy-coverage.sh" in calls), (0, VALID_GO_COV, False, "SF:sentinel.rs\nend_of_record\n", False, True), proc_ok.stderr)
            rfile = Path(td).resolve() / "rfile"
            rfile.write_text("x\n", encoding="utf-8")
            bad_cases = (({"RUNNER_TEMP": ""}, "RUNNER_TEMP must be", False), ({"RUNNER_TEMP": "clients/go"}, "RUNNER_TEMP must be", False), ({"RUNNER_TEMP": str(rlink)}, "RUNNER_TEMP must be", False), ({"RUNNER_TEMP": str(Path(td).resolve() / "missing_rtemp"), "STUB_RUN_REAL": "1"}, "RUNNER_TEMP must be", False), ({"RUNNER_TEMP": str(rfile), "STUB_RUN_REAL": "1"}, "RUNNER_TEMP must be", False), ({}, "missing or empty", True), ({"STUB_COV": VALID_GO_COV, "STUB_TOUCH_CANON": "1"}, "unexpected clients/go/coverage.out", True), ({"STUB_COV": ""}, "missing or empty", True), ({"STUB_COV": "SF:lib.rs\nDA:1,1\n"}, "invalid Go coverage header", True), ({"STUB_COV": "mode: set\n"}, "has no data rows", True), ({"STUB_COV": f"{VALID_GO_COV}{COV_FIXTURE_ROW}\n"}, "contains tagged fixture rows", True), ({"STUB_COV": f"mode: set\n{COV_CONSENSUS_ROW}\n"}, "missing production internal/mdbx rows", True), ({"STUB_COV": f"mode: set\n{COV_CONSENSUS_ROW}\n{COV_MDBX_TEST_ROW}\n"}, "missing production internal/mdbx rows", True), ({"STUB_RC": "1"}, "", True))
            for idx, (ov, needle, ran) in enumerate(bad_cases):
                with self.subTest(bad_probe=idx):
                    probe_out.write_text(VALID_GO_COV, encoding="utf-8")
                    log.write_text("", encoding="utf-8")
                    proc = _run_bash(probe_script, cwd=ws, env={**base_env, **ov})
                    self.assertEqual((proc.returncode != 0, needle in proc.stderr, bool(log.read_text(encoding="utf-8")), sentinel.read_text(encoding="utf-8")), (True, True, ran, "SF:sentinel.rs\nend_of_record\n"), proc.stderr)

    @_NEED_YAML
    def test_push_coverage(self) -> None:
        route_s, gen_s, rep_s, fin_s = (_step_by_id(self.cov_doc, "coverage", sid)["run"] for sid in ("go_route", "gen_go", "report_go", "final_go"))
        with tempfile.TemporaryDirectory() as td:
            h = _setup_genesis_history(td)
            repo, base_j0, installed_j1, readme_j1, restored_j0 = h["repo"], str(h["base_j0"]), str(h["installed_j1"]), str(h["readme_j1"]), str(h["restored_j0"])
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            out_tr = Path(td) / "tr.out"
            p_tr = _run_bash(route_s, cwd=repo, env=_push_route_env(td, base_j0, installed_j1, GITHUB_OUTPUT=str(out_tr)))
            self.assertEqual(p_tr.returncode, 0, p_tr.stderr)
            self.assertEqual(_route_tuple(_parse_kv_output(out_tr)), ("true", base_j0, installed_j1, installed_j1), p_tr.stderr)
            _git(repo, "checkout", "--detach", "-q", readme_j1)
            out_ret = Path(td) / "ret.out"
            p_ret = _run_bash(route_s, cwd=repo, env=_push_route_env(td, installed_j1, readme_j1, GITHUB_OUTPUT=str(out_ret)))
            _git(repo, "checkout", "--detach", "-q", restored_j0)
            out_res = Path(td) / "res.out"
            p_res = _run_bash(route_s, cwd=repo, env=_push_route_env(td, readme_j1, restored_j0, GITHUB_OUTPUT=str(out_res)))
            self.assertEqual(p_ret.returncode, 0, p_ret.stderr)
            self.assertEqual(p_res.returncode, 0, p_res.stderr)
            self.assertEqual((_route_tuple(_parse_kv_output(out_ret)), _route_tuple(_parse_kv_output(out_res))), (("true", installed_j1, readme_j1, readme_j1), ("false", "", restored_j0, restored_j0)))
            _git(repo, "checkout", "--detach", "-q", installed_j1)
            log, gen_out, valid_cov = Path(td) / "cov_push.log", Path(td) / "gen_push.out", VALID_GO_COV
            _write_exec(repo / "scripts/dev-env.sh", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "DEV_ENV|%s\\n" "$*" >> "$STUB_LOG"\nprintf "%s" "$STUB_COV" > clients/go/coverage.out\n')
            _write_exec(repo / "scripts/run-codacy-coverage.sh", "#!/usr/bin/env bash\nexit 99\n")
            _write_exec(repo / "scripts/codacy-coverage-reporter.sh", '#!/usr/bin/env bash\nprintf "REP|%s\\n" "$*" >> "$STUB_LOG"\n')
            p_gen = _run_bash(gen_s, cwd=repo, env={**os.environ, "STUB_LOG": str(log), "STUB_COV": valid_cov, "EXPECTED_HEAD_SHA": installed_j1, "GITHUB_OUTPUT": str(gen_out)})
            self.assertEqual(p_gen.returncode, 0, p_gen.stderr)
            sha256_cov = _parse_kv_output(gen_out)["go_sha256"]
            rep_env = {**os.environ, "STUB_LOG": str(log), "CODACY_API_TOKEN": "tok", "CODACY_ORGANIZATION_PROVIDER": "gh", "CODACY_USERNAME": "2tbmz9y2xt-lang", "CODACY_PROJECT_NAME": "rubin-protocol", "CODACY_COMMIT_UUID": installed_j1, "EXPECTED_GO_SHA256": sha256_cov}
            p_rep, p_fin = _run_bash(rep_s, cwd=repo, env=rep_env), _run_bash(fin_s, cwd=repo, env=rep_env)
            p_bad_sha = _run_bash(rep_s, cwd=repo, env={**rep_env, "EXPECTED_GO_SHA256": "0" * 64})
            p_stale = _run_bash(gen_s, cwd=repo, env={**os.environ, "STUB_LOG": str(log), "STUB_COV": valid_cov, "EXPECTED_HEAD_SHA": readme_j1, "GITHUB_OUTPUT": str(Path(td) / "stale.out")})
            self.assertEqual((p_gen.returncode, sha256_cov, p_rep.returncode, p_fin.returncode, p_bad_sha.returncode != 0, p_stale.returncode != 0, log.read_text(encoding="utf-8").splitlines()), (0, hashlib.sha256(valid_cov.encode("utf-8")).hexdigest(), 0, 0, True, True, ["DEV_ENV|--go -- scripts/run-codacy-coverage.sh", f"REP|report -a tok --organization-provider gh -u 2tbmz9y2xt-lang -p rubin-protocol --commit-uuid {installed_j1} -r clients/go/coverage.out --force-coverage-parser go --partial", f"REP|final -a tok --organization-provider gh -u 2tbmz9y2xt-lang -p rubin-protocol --commit-uuid {installed_j1}"]))


class GoCiRuntimePerfCutoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.perf_doc = _load_yaml(PERF_WORKFLOW) if yaml else {}

    def test_perf_suite_go_only_and_failure_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, out_dir, stub_bin, log, cargo_tgt, out_bad, trap_dir, work_dir, no_rust = (Path(td) / n for n in ("repo", "out", "bin", "calls.log", "target", "uncreated", "trap", "work", "no_rust"))
            crit_sentinel = cargo_tgt / "criterion" / "rubin_node_txpool" / "sentinel.txt"
            for d in (repo / "clients/go", repo / "clients/rust", out_dir, crit_sentinel.parent, trap_dir / "repo/clients/go", trap_dir / "clients/go", trap_dir / "clients/rust", work_dir / "repo/clients/go", work_dir / "repo/clients/rust", no_rust / "clients/go"):
                d.mkdir(parents=True)
            (out_dir / "rust_metrics.json").write_text('{"stale":true}\n', encoding="utf-8")
            crit_sentinel.write_text("keep\n", encoding="utf-8")
            default_go = Path(td) / "go_default.txt"
            default_go.write_text(_go_bench_lines(GO_PERF_BENCHMARKS) + "\n", encoding="utf-8")
            _write_exec(stub_bin / "go", '#!/usr/bin/env bash\nprintf "GO|%s|%s\\n" "$(pwd -P)" "$*" >> "$STUB_LOG"\nif [[ -n "${STUB_GO_OUT+x}" ]]; then printf "%s\\n" "$STUB_GO_OUT"; else cat "$STUB_GO_DEFAULT"; fi\nexit "${STUB_GO_RC:-0}"\n')
            _write_exec(stub_bin / "cargo", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "CARGO|%s|%s\\n" "$(pwd -P)" "$*" >> "$STUB_LOG"\nif [[ "${STUB_CARGO_RC:-0}" != "0" ]]; then exit "${STUB_CARGO_RC}"; fi\nif [[ "${1:-}" == "bench" ]]; then mkdir -p "$CARGO_TARGET_DIR/criterion/rubin_node_txpool/admit/new"; printf \'{"mean":{"point_estimate":123.0,"confidence_interval":{"lower_bound":120.0,"upper_bound":126.0}}}\\n\' > "$CARGO_TARGET_DIR/criterion/rubin_node_txpool/admit/new/estimates.json"; fi\n')
            def run_suite(extra_env: dict[str, str], args: tuple[str, ...] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
                env = {**{k: v for k, v in os.environ.items() if k not in {"RUBIN_GO_ONLY", "RUBIN_P2P_INTEROP", "CARGO_TARGET_DIR"}}, "PATH": f"{stub_bin}:{os.environ['PATH']}", "STUB_LOG": str(log), "STUB_GO_DEFAULT": str(default_go), **extra_env}
                return subprocess.run(["bash", str(PERF_SUITE), *(args if args is not None else ("--repo-root", str(repo), "--output-dir", str(out_dir)))], cwd=cwd or repo, env=env, capture_output=True, text=True, check=False)
            proc_ok = run_suite({"RUBIN_GO_ONLY": "1"})
            self.assertEqual((proc_ok.returncode, (out_dir / "go_metrics.json").is_file(), (out_dir / "rust_metrics.json").read_text(encoding="utf-8"), crit_sentinel.exists(), "CARGO|" in log.read_text(encoding="utf-8"), run_suite({"RUBIN_GO_ONLY": "1", "CARGO_TARGET_DIR": "relative/path"}).returncode), (0, True, '{"stale":true}\n', True, False, 0), proc_ok.stderr)
            log.write_text("", encoding="utf-8")
            proc_rel = run_suite({"RUBIN_GO_ONLY": "1", "CDPATH": f"{trap_dir}:."}, ("--repo-root", "repo", "--output-dir", "rel_out"), cwd=work_dir)
            proc_rel_d = run_suite({"CARGO_TARGET_DIR": str(cargo_tgt), "CDPATH": f"{trap_dir}:."}, ("--repo-root", "repo", "--output-dir", "rel_out"), cwd=work_dir)
            rel_calls = log.read_text(encoding="utf-8")
            self.assertEqual((proc_rel.returncode, proc_rel_d.returncode, (work_dir / "rel_out" / "go_metrics.json").is_file(), (work_dir / "rel_out" / "rust_metrics.json").is_file(), f"GO|{(work_dir / 'repo/clients/go').resolve()}|" in rel_calls, f"CARGO|{(work_dir / 'repo/clients/rust').resolve()}|" in rel_calls, str(trap_dir.resolve()) not in rel_calls), (0, 0, True, True, True, True, True), proc_rel.stderr + proc_rel_d.stderr)
            tee_bin = Path(td) / "tee_bin"
            _write_exec(tee_bin / "tee", '#!/usr/bin/env bash\ncat > "$1"\nexit 1\n')
            for fail_env in ({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": "no benchmark rows"}, {"RUBIN_GO_ONLY": "1", "STUB_GO_RC": "1"}, {"RUBIN_GO_ONLY": "1", "PATH": f"{tee_bin}:{stub_bin}:{os.environ['PATH']}"}):
                (out_dir / "go_metrics.json").write_text('{"stale":true}\n', encoding="utf-8")
                self.assertEqual((run_suite(fail_env).returncode, (out_dir / "go_metrics.json").exists()), (1, False))
            self.assertIn("BenchmarkMempoolAddTx-8", (out_dir / "go_runtime_raw.txt").read_text(encoding="utf-8"))
            proc_bad, proc_dual = run_suite({"RUBIN_GO_ONLY": "2"}, ("--repo-root", str(repo), "--output-dir", str(out_bad))), run_suite({})
            bad_cli_args = (("--repo-root",), ("--repo-root", str(repo), "--output-dir"), ("--repo-root", str(repo)), ("--output-dir", str(out_bad)), ("--unknown",))
            self.assertEqual((proc_bad.returncode, out_bad.exists(), "RUBIN_GO_ONLY" in proc_bad.stderr, [(run_suite({"RUBIN_GO_ONLY": "1"}, a).returncode, out_bad.exists()) for a in bad_cli_args], proc_dual.returncode, "CARGO_TARGET_DIR must be an absolute path" in proc_dual.stderr), (2, False, True, [(2, False)] * len(bad_cli_args), 2, True))
            crit_sentinel.parent.mkdir(parents=True, exist_ok=True)
            crit_sentinel.write_text("keep\n", encoding="utf-8")
            log.write_text("", encoding="utf-8")
            proc_d = run_suite({"CARGO_TARGET_DIR": str(cargo_tgt)})
            rust_doc, calls = json.loads((out_dir / "rust_metrics.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite), log.read_text(encoding="utf-8")
            rust_cwd = (repo / "clients/rust").resolve()
            self.assertEqual((proc_d.returncode, crit_sentinel.exists(), "stale" in rust_doc, rust_doc["metrics"]["rubin_node_txpool/admit"]["ns_per_op"], f"CARGO|{rust_cwd}|clean --workspace" in calls, f"CARGO|{rust_cwd}|bench " in calls, [run_suite({"CARGO_TARGET_DIR": str(cargo_tgt), **ov}).returncode for ov in ({"STUB_GO_RC": "1"}, {"STUB_CARGO_RC": "1"}, {"STUB_GO_RC": "1", "STUB_CARGO_RC": "1"})]), (0, False, False, 123.0, True, True, [1, 2, 3]), proc_d.stderr)
            log.write_text("", encoding="utf-8")
            proc_no_rust = run_suite({"CARGO_TARGET_DIR": str(cargo_tgt)}, ("--repo-root", str(no_rust), "--output-dir", str(out_dir)), cwd=Path(td))
            self.assertEqual((proc_no_rust.returncode, "CARGO|" not in log.read_text(encoding="utf-8")), (2, True), proc_no_rust.stderr)

    def test_perf_suite_completeness_and_compare_no_data(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base_out, head_out, cmp_out, stub_bin, cargo_tgt = (Path(td) / n for n in ("repo", "base", "head", "cmp", "bin", "target"))
            for d in (repo / "clients/go", repo / "clients/rust", base_out, head_out, cargo_tgt):
                d.mkdir(parents=True)
            _write_exec(stub_bin / "go", '#!/usr/bin/env bash\nprintf "%s\\n" "${STUB_GO_OUT:-}"\nexit "${STUB_GO_RC:-0}"\n')
            _write_exec(stub_bin / "cargo", '#!/usr/bin/env bash\nset -euo pipefail\nif [[ "${STUB_CARGO_RC:-0}" != "0" ]]; then exit "${STUB_CARGO_RC}"; fi\nif [[ "${1:-}" == "bench" ]]; then mkdir -p "$CARGO_TARGET_DIR/criterion/rubin_node_txpool/admit/new"; printf \'{"mean":{"point_estimate":123.0,"confidence_interval":{"lower_bound":120.0,"upper_bound":126.0}}}\\n\' > "$CARGO_TARGET_DIR/criterion/rubin_node_txpool/admit/new/estimates.json"; fi\n')
            clean_env = {**{k: v for k, v in os.environ.items() if k not in {"RUBIN_GO_ONLY", "RUBIN_P2P_INTEROP", "CARGO_TARGET_DIR"}}, "PATH": f"{stub_bin}:{os.environ['PATH']}"}
            all_seven, one_of_seven, six_of_seven, no_first = _go_bench_lines(GO_PERF_BENCHMARKS), _go_bench_lines((GO_PERF_BENCHMARKS[0],)), _go_bench_lines(GO_PERF_BENCHMARKS[:4] + GO_PERF_BENCHMARKS[5:]), _go_bench_lines(GO_PERF_BENCHMARKS[1:])
            inf_bop = f"{GO_PERF_BENCHMARKS[0]}-8\t1\t100.0 ns/op\t1{'0' * 310} B/op\t1 allocs/op\n{no_first}"
            inf_ns = f"{GO_PERF_BENCHMARKS[0]}-8\t1\t1{'0' * 310} ns/op\t10 B/op\t1 allocs/op\n{no_first}"
            missing_six = "missing: " + ", ".join(GO_PERF_BENCHMARKS[1:])
            proc_base = subprocess.run(["bash", str(PERF_SUITE), "--repo-root", str(repo), "--output-dir", str(base_out)], cwd=repo, env={**clean_env, "RUBIN_GO_ONLY": "1", "STUB_GO_OUT": all_seven}, capture_output=True, text=True, check=False)
            self.assertEqual((proc_base.returncode, (base_out / "go_metrics.json").is_file()), (0, True), proc_base.stderr)
            (base_out / "exit_code.txt").write_text("0\n", encoding="utf-8")
            inc_cases = (({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": one_of_seven}, 1, missing_six), ({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": six_of_seven}, 1, "missing: BenchmarkCopyUtxoSet"), ({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": no_first}, 1, "missing: BenchmarkMempoolAddTx"), ({"CARGO_TARGET_DIR": str(cargo_tgt), "STUB_GO_OUT": one_of_seven}, 1, missing_six), ({"CARGO_TARGET_DIR": str(cargo_tgt), "STUB_GO_OUT": six_of_seven}, 1, "missing: BenchmarkCopyUtxoSet"), ({"CARGO_TARGET_DIR": str(cargo_tgt), "STUB_GO_OUT": no_first}, 1, "missing: BenchmarkMempoolAddTx"), ({"CARGO_TARGET_DIR": str(cargo_tgt), "STUB_GO_OUT": six_of_seven, "STUB_CARGO_RC": "1"}, 3, "missing: BenchmarkCopyUtxoSet"), ({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": inf_bop}, 1, "invalid JSON:"), ({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": inf_ns}, 1, "invalid JSON:"), ({"CARGO_TARGET_DIR": str(cargo_tgt), "STUB_GO_OUT": inf_bop}, 1, "invalid JSON:"))
            for idx, (ov, want_rc, missing_text) in enumerate(inc_cases):
                with self.subTest(incomplete=idx):
                    (head_out / "go_metrics.json").write_text('{"stale":true}\n', encoding="utf-8")
                    proc = subprocess.run(["bash", str(PERF_SUITE), "--repo-root", str(repo), "--output-dir", str(head_out)], cwd=repo, env={**clean_env, **ov}, capture_output=True, text=True, check=False)
                    self.assertEqual((proc.returncode, (head_out / "go_metrics.json").exists(), "ERROR: incomplete Go runtime benchmarks" in proc.stderr, missing_text in proc.stderr), (want_rc, False, True, True), proc.stderr)
            proc_cargo = subprocess.run(["bash", str(PERF_SUITE), "--repo-root", str(repo), "--output-dir", str(head_out)], cwd=repo, env={**clean_env, "CARGO_TARGET_DIR": str(cargo_tgt), "STUB_GO_OUT": all_seven, "STUB_CARGO_RC": "1"}, capture_output=True, text=True, check=False)
            self.assertEqual((proc_cargo.returncode, (head_out / "go_metrics.json").is_file()), (2, True), proc_cargo.stderr)
            proc_inc = subprocess.run(["bash", str(PERF_SUITE), "--repo-root", str(repo), "--output-dir", str(head_out)], cwd=repo, env={**clean_env, "RUBIN_GO_ONLY": "1", "STUB_GO_OUT": six_of_seven}, capture_output=True, text=True, check=False)
            (head_out / "exit_code.txt").write_text(f"{proc_inc.returncode}\n", encoding="utf-8")
            cmp_proc = subprocess.run([sys.executable, str(COMPARE_PERF), "--base-dir", str(base_out), "--head-dir", str(head_out), "--summary", str(cmp_out / "summary.md"), "--output", str(cmp_out / "delta.json")], cwd=repo, env={**clean_env, "RUBIN_GO_ONLY": "1"}, capture_output=True, text=True, check=False)
            delta = json.loads((cmp_out / "delta.json").read_text(encoding="utf-8"), parse_constant=_parse_finite, parse_float=_parse_finite)
            self.assertEqual((proc_inc.returncode, (head_out / "go_metrics.json").exists(), cmp_proc.returncode, delta["advisory_status"], delta["base_exit_code"], delta["head_exit_code"], bool(delta["input_issues"]), "go_metrics.json" in " ".join(delta["input_issues"])), (1, False, 0, "no_data", 0, 1, True, True), cmp_proc.stderr)

    @_NEED_YAML
    def test_perf_workflow_route_wiring_and_dispatch(self) -> None:
        steps, rust_names = self.perf_doc["jobs"]["runtime-perf"]["steps"], {"Resolve Rust cache identity", "Cache Cargo registry", "Cache Rust runtime perf target"}
        perf_envs = [ROUTE_ENV, {"GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "BASE_SHA": "${{ steps.go_route.outputs.base_sha }}", "HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}", "PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}"}, {"CARGO_TARGET_DIR": "${{ runner.temp }}/runtime-perf-target", "GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "BASE_SHA": "${{ steps.go_route.outputs.base_sha }}"}, {"CARGO_TARGET_DIR": "${{ runner.temp }}/runtime-perf-target", "GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"}, {"GO_ONLY": "${{ steps.go_route.outputs.go_only }}"}, {"GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"}]
        route_s, prep_s, base_s, head_s, cmp_s, trend_s = (_step_by_id(self.perf_doc, "runtime-perf", sid)["run"] for sid in ("go_route", "prepare_base", "run_base", "run_head", "compare_perf", "build_trend"))
        self.assertEqual(([s.get("if") for s in steps if (s.get("name") in rust_names) or str(s.get("uses", "")).startswith("dtolnay/rust-toolchain@")], [_step_by_id(self.perf_doc, "runtime-perf", sid)["env"] for sid in ("go_route", "prepare_base", "run_base", "run_head", "compare_perf", "build_trend")], LEGACY_SELECTOR_BLOB in route_s), (["steps.go_route.outputs.go_only != 'true'"] * 4, perf_envs, True))
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            td_real, log, stub_bin, out_go, out_mix, dual_tmp = repo.parent, repo.parent / "perf.log", repo.parent / "bin", repo.parent / "go.out", repo.parent / "mix.out", repo.parent / "dual_tmp"
            dual_tmp.mkdir()
            prep_env = {**os.environ, "RUNNER_TEMP": str(td_real), "GO_ONLY": "true", "BASE_SHA": base_sha, "HEAD_SHA": head_go, "PR_BASE_SHA": base_sha}
            self.assertEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(str(td_real), base_sha, merge_sha, PR_HEAD_SHA=head_go, GITHUB_OUTPUT=str(out_go))).returncode, 0)
            self.assertEqual((_route_tuple(_parse_kv_output(out_go)), _git(repo, "rev-parse", "HEAD"), _run_bash(prep_s, cwd=repo, env=prep_env).returncode, _git(td_real / "runtime-perf-base", "rev-parse", "HEAD"), [_run_bash(prep_s, cwd=repo, env={**prep_env, **bp}).returncode != 0 for bp in ({"BASE_SHA": head_go}, {"GO_ONLY": ""})]), (("true", base_sha, head_go, merge_sha), head_go, 0, base_sha, [True, True]))
            _git(repo, "checkout", "--detach", "-q", merge_sha)
            out_push = td_real / "push.out"
            self.assertEqual((_run_bash(route_s, cwd=repo, env=_pr_route_env(str(td_real), base_sha, merge_sha, PR_HEAD_SHA=head_mix, GITHUB_OUTPUT=str(out_mix))).returncode, _route_tuple(_parse_kv_output(out_mix)), _git(repo, "rev-parse", "HEAD"), _run_bash(route_s, cwd=repo, env=_pr_route_env(str(td_real), base_sha, merge_sha, EVENT_NAME="push", PR_HEAD_SHA="", GITHUB_OUTPUT=str(out_push))).returncode, _route_tuple(_parse_kv_output(out_push)), _git(repo, "rev-parse", "HEAD")), (0, ("false", base_sha, head_mix, merge_sha), merge_sha, 0, ("false", "", merge_sha, merge_sha), merge_sha))
            _git(repo, "checkout", "--detach", "-q", head_go)
            _write_exec(repo / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "DEV_ENV|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{CARGO_TARGET_DIR:-UNSET}}" "$*" >> "{log}"\nif [[ "$*" == *"compare_runtime_perf.py"* ]]; then mkdir -p artifacts/runtime-perf; printf "ok\\n" > artifacts/runtime-perf/summary.md; fi\nexit "${{STUB_RC:-0}}"\n')
            _write_exec(repo / "scripts" / "runtime_perf" / "run_runtime_perf_suite.sh", f'#!/usr/bin/env bash\nprintf "DIRECT_SUITE|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{CARGO_TARGET_DIR:-UNSET}}" "$*" >> "{log}"\nexit "${{STUB_RC:-0}}"\n')
            _write_exec(stub_bin / "python3", f'#!/usr/bin/env bash\nprintf "DIRECT_PY|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "$*" >> "{log}"\nif [[ "$*" == *"compare_runtime_perf.py"* ]]; then mkdir -p artifacts/runtime-perf; printf "ok\\n" > artifacts/runtime-perf/summary.md; fi\n')
            self.assertEqual((_run_bash(prep_s, cwd=repo, env={**prep_env, "RUNNER_TEMP": str(dual_tmp), "GO_ONLY": "false"}).returncode, _git(dual_tmp / "runtime-perf-base", "rev-parse", "HEAD")), (0, base_sha))
            denv = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}", "RUNNER_TEMP": str(td_real), "RUBIN_GO_ONLY": "1", "CARGO_TARGET_DIR": "/tmp/target", "GITHUB_STEP_SUMMARY": str(td_real / "summary.md"), "GITHUB_RUN_ID": "9", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_RUN_NUMBER": "3", "GITHUB_SHA": merge_sha, "GITHUB_REF": "refs/pull/1/merge", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_WORKFLOW": "runtime-perf-guardrails"}
            cmp_args, trend_head, trend_tail = "scripts/runtime_perf/compare_runtime_perf.py --base-dir artifacts/runtime-perf/base --head-dir artifacts/runtime-perf/head --summary artifacts/runtime-perf/summary.md --output artifacts/runtime-perf/delta.json", "scripts/runtime_perf/build_runtime_perf_trend.py --run-dir artifacts/runtime-perf/head --output artifacts/runtime-perf/trend.json --summary artifacts/runtime-perf/trend.md --run-id 9 --run-attempt 2 --run-number 3 --sha", "--ref refs/pull/1/merge --event-name pull_request --workflow runtime-perf-guardrails"
            perf_cases = ((base_s, {"GO_ONLY": "true", "BASE_SHA": base_sha, "STUB_RC": "1"}, "artifacts/runtime-perf/base/exit_code.txt", "1", f"DEV_ENV|UNSET|UNSET|--go -- scripts/runtime_perf/run_runtime_perf_suite.sh --repo-root {td_real}/runtime-perf-base --output-dir {repo}/artifacts/runtime-perf/base"), (base_s, {"RUNNER_TEMP": str(dual_tmp), "GO_ONLY": "false", "BASE_SHA": base_sha}, "artifacts/runtime-perf/base/exit_code.txt", "0", f"DIRECT_SUITE|UNSET|/tmp/target|--repo-root {dual_tmp}/runtime-perf-base --output-dir {repo}/artifacts/runtime-perf/base"), (head_s, {"GO_ONLY": "true", "HEAD_SHA": head_go, "STUB_RC": "1"}, "artifacts/runtime-perf/head/exit_code.txt", "1", f"DEV_ENV|UNSET|UNSET|--go -- scripts/runtime_perf/run_runtime_perf_suite.sh --repo-root {repo} --output-dir {repo}/artifacts/runtime-perf/head"), (head_s, {"GO_ONLY": "false", "HEAD_SHA": head_go}, "artifacts/runtime-perf/head/exit_code.txt", "0", f"DIRECT_SUITE|UNSET|/tmp/target|--repo-root {repo} --output-dir {repo}/artifacts/runtime-perf/head"), (cmp_s, {"GO_ONLY": "true"}, None, None, f"DEV_ENV|UNSET|/tmp/target|--go -- python3 {cmp_args}"), (cmp_s, {"GO_ONLY": "false"}, None, None, f"DIRECT_PY|UNSET|{cmp_args}"), (trend_s, {"GO_ONLY": "true", "HEAD_SHA": head_go}, None, None, f"DEV_ENV|UNSET|/tmp/target|--go -- python3 {trend_head} {head_go} {trend_tail}"), (trend_s, {"GO_ONLY": "false", "HEAD_SHA": head_go}, None, None, f"DIRECT_PY|UNSET|{trend_head} {merge_sha} {trend_tail}"))
            for script, extra, rc_rel, want_exit, expected_line in perf_cases:
                log.write_text("", encoding="utf-8")
                proc = _run_bash(script, cwd=repo, env={**denv, **extra})
                self.assertEqual((proc.returncode, log.read_text(encoding="utf-8").splitlines(), None if rc_rel is None else (repo / rc_rel).read_text(encoding="utf-8").strip()), (0, [expected_line], want_exit), proc.stderr)
            for script, extra, rc_rel in ((base_s, {"GO_ONLY": "true", "BASE_SHA": base_sha}, "artifacts/runtime-perf/base/exit_code.txt"), (head_s, {"GO_ONLY": "true", "HEAD_SHA": head_go}, "artifacts/runtime-perf/head/exit_code.txt")):
                rc_path = repo / rc_rel
                rc_path.unlink()
                rc_path.mkdir()
                self.assertNotEqual(_run_bash(script, cwd=repo, env={**denv, **extra}).returncode, 0)
                rc_path.rmdir()
            for script, bad_extra in ((base_s, {"GO_ONLY": "true", "BASE_SHA": head_go}), (head_s, {"GO_ONLY": "true", "HEAD_SHA": base_sha}), (cmp_s, {"GO_ONLY": ""}), (trend_s, {"GO_ONLY": "", "HEAD_SHA": head_go}), (trend_s, {"GO_ONLY": "true", "HEAD_SHA": ""})):
                log.write_text("", encoding="utf-8")
                self.assertEqual((_run_bash(script, cwd=repo, env={**denv, **bad_extra}).returncode != 0, log.read_text(encoding="utf-8")), (True, ""))


@_NEED_YAML
class GoCiCodeqlAndDepsubCutoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.codeql_doc, cls.depsub_doc = _load_yaml(CODEQL_WORKFLOW), _load_yaml(DEPSUB_WORKFLOW)

    def test_codeql_workflow_wiring_and_matrix_routing(self) -> None:
        classify, analyze, route_step = self.codeql_doc["jobs"]["classify"], self.codeql_doc["jobs"]["analyze"], _step_by_id(self.codeql_doc, "classify", "go_route")
        route_s, full_m = route_step["run"], _expected_codeql_matrix()
        self.assertEqual((LEGACY_SELECTOR_BLOB in route_s, classify["outputs"], route_step["env"], classify["permissions"], classify["steps"][0]["with"]["fetch-depth"], analyze["needs"], analyze["permissions"], analyze["strategy"]["matrix"], _step_by_name(self.codeql_doc, "analyze", "Checkout")["with"]["ref"], [s.get("name") for s in analyze["steps"]]), (True, {"go_only": "${{ steps.go_route.outputs.go_only }}", "base_sha": "${{ steps.go_route.outputs.base_sha }}", "head_sha": "${{ steps.go_route.outputs.head_sha }}", "event_sha": "${{ steps.go_route.outputs.event_sha }}", "matrix": "${{ steps.go_route.outputs.matrix }}"}, ROUTE_ENV, {"contents": "read"}, 0, "classify", {"actions": "read", "contents": "read", "security-events": "write"}, "${{ fromJson(needs.classify.outputs.matrix) }}", "${{ needs.classify.outputs.go_only == 'true' && needs.classify.outputs.head_sha || '' }}", ["Checkout", "Prepare OpenSSL bundle", "Initialize CodeQL", "Autobuild", "Perform CodeQL Analysis"]))
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            for tag, ov, want_rt in (("go", {"PR_HEAD_SHA": head_go}, ("true", base_sha, head_go, merge_sha)), ("mix", {"PR_HEAD_SHA": head_mix}, ("false", base_sha, head_mix, merge_sha)), ("push", {"EVENT_NAME": "push", "PR_HEAD_SHA": ""}, ("false", "", merge_sha, merge_sha)), ("sched", {"EVENT_NAME": "schedule", "PR_HEAD_SHA": ""}, ("false", "", merge_sha, merge_sha))):
                out_p = Path(td) / f"{tag}.out"
                self.assertEqual((_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_p), **ov)).returncode, _route_tuple(kv := _parse_kv_output(out_p)), _parse_codeql_matrix(kv["matrix"])), (0, want_rt, full_m))

    def test_depsub_workflow_wiring_and_snapshot_routing(self) -> None:
        job = self.depsub_doc["jobs"]["dependency-submission"]
        steps, route_step, submit = job["steps"], _step_by_id(self.depsub_doc, "dependency-submission", "go_route"), _step_by_name(self.depsub_doc, "dependency-submission", "Submit dependency snapshot")
        route_s = route_step["run"]
        self.assertEqual((LEGACY_SELECTOR_BLOB in route_s, route_step["env"], self.depsub_doc["permissions"], job["if"], len(steps), steps[0]["with"]["fetch-depth"], steps[1]["uses"].startswith("step-security/harden-runner@"), steps[2]["id"], steps[3]["name"], _pinned_action(submit["uses"]), submit["with"]), (True, ROUTE_ENV | {"PR_HEAD_REF": "${{ github.event.pull_request.head.ref }}"}, {"contents": "write", "id-token": "write"}, "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository", 4, 0, True, "go_route", "Submit dependency snapshot", "advanced-security/component-detection-dependency-submission-action", {"detectorsCategories": "${{ steps.go_route.outputs.detectors_categories }}", "correlator": "${{ steps.go_route.outputs.correlator }}", "fail-on-empty": "${{ steps.go_route.outputs.fail_on_empty }}", "snapshot-sha": "${{ steps.go_route.outputs.snapshot_sha }}", "snapshot-ref": "${{ steps.go_route.outputs.snapshot_ref }}"}))
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            _git(repo, "push", "-q", "origin", f"{head_mix}:refs/heads/team/refs/heads/feat-go", f"{head_go}:refs/heads/team/refs/heads/missing-branch")
            dual_dep = ("Cargo,GoMod", "repo-manifests", "false", "", "")
            for tag, ov, want_rt, want_dep, want_co in (("go", {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, ("true", base_sha, head_go, merge_sha), ("GoMod", "repo-manifests-go-pr", "true", head_go, "refs/heads/feat-go"), head_go), ("mix", {"PR_HEAD_SHA": head_mix, "PR_HEAD_REF": "feat-mix"}, ("false", base_sha, head_mix, merge_sha), dual_dep, merge_sha), ("push", {"EVENT_NAME": "push", "PR_HEAD_SHA": "", "PR_HEAD_REF": ""}, ("false", "", merge_sha, merge_sha), dual_dep, merge_sha), ("fork", {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PR_HEAD_REPO": "fork/rubin-protocol"}, ("false", base_sha, head_go, merge_sha), dual_dep, merge_sha), ("nonanc", {"PR_BASE_SHA": merge_sha, "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, ("false", merge_sha, head_go, merge_sha), dual_dep, merge_sha)):
                _git(repo, "checkout", "--detach", "-q", merge_sha)
                out_p = Path(td) / f"{tag}.out"
                self.assertEqual((_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_p), **ov)).returncode, _route_tuple(kv := _parse_kv_output(out_p)), kv["detectors_categories"], kv["correlator"], kv["fail_on_empty"], kv["snapshot_sha"], kv["snapshot_ref"], _git(repo, "rev-parse", "HEAD")), (0, want_rt, *want_dep, want_co))
            _git(repo, "push", "-q", "origin", f"{head_go}:refs/heads/main")
            for idx, bad in enumerate(({"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "main"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-mix"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "missing-branch"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": ""}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "bad..ref"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "bad ref"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat\tgo"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-*"}, {"PR_BASE_SHA": "0" * 40, "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"})):
                bad_out = Path(td) / f"bad_{idx}.out"
                self.assertEqual((_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(bad_out), **bad)).returncode != 0, bad_out.exists()), (True, False))

    def test_five_workflows_auth_and_base_selector_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            mb_bin = Path(td) / "mb_bin"
            _write_exec(mb_bin / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "merge-base" ]]; then exit 128; fi\nexec "{shutil.which("git")}" "$@"\n')
            _git(repo, "checkout", "-q", "-b", "feat-selfgrant", base_sha)
            fake_sel = "#!/usr/bin/env python3\nimport os, pathlib\npathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('go_only=true\\n', encoding='utf-8')\n"
            fake_h = _commit_files(repo, {"clients/rust/lib.rs": "pub fn z() {}\n", "tools/ci_test_relevance.py": fake_sel, "typing.py": "raise SystemExit(99)\n", "unicodedata.py": "raise SystemExit(99)\n"}, "selfgrant")
            _git(repo, "push", "-q", "origin", "feat-selfgrant")
            broken_base, broken_head = _commit_broken_pair(repo, base_sha)
            bad_out_pairs = tuple(_commit_broken_pair(repo, base_sha, f"import os, pathlib\npathlib.Path(os.environ['GITHUB_OUTPUT']).write_text({txt!r}, encoding='utf-8')\n{tail}") for txt, tail in (("", ""), ("run_test=true\n", ""), ("go_only=true\n\n", ""), ("go_only=false\ngo_only=true\n", ""), ("go_only=true\n", "raise SystemExit(1)\n"), ("go_only=false\n", "raise SystemExit(1)\n")))
            push_j0_ov = {"EVENT_NAME": "push", "EVENT_REF": "refs/heads/main", "PUSH_BEFORE_SHA": head_mix, "PUSH_AFTER_SHA": merge_sha, "PUSH_CREATED_JSON": "false", "PUSH_DELETED_JSON": "false", "PUSH_FORCED_JSON": "false", "PR_HEAD_SHA": "", "PR_HEAD_REF": ""}
            dual_cases = (({"PR_HEAD_SHA": fake_h, "PR_HEAD_REF": "feat-selfgrant", "PYTHONPATH": "."}, ("false", base_sha, fake_h, merge_sha)), ({"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PR_HEAD_REPO": "fork/rubin-protocol"}, ("false", base_sha, head_go, merge_sha)), ({"REPO_FULL_NAME": "fork/rubin-protocol", "PR_HEAD_REPO": "fork/rubin-protocol", "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, ("false", base_sha, head_go, merge_sha)), (push_j0_ov, ("false", "", merge_sha, merge_sha)), ({"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PR_BASE_REF": "dev"}, ("false", base_sha, head_go, merge_sha)), ({"PR_BASE_SHA": merge_sha, "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, ("false", merge_sha, head_go, merge_sha)))
            bad_cases = ({"PR_BASE_SHA": "0" * 40, "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PATH": f"{mb_bin}:{os.environ['PATH']}"}, {"PR_HEAD_SHA": "not-a-sha", "PR_HEAD_REF": "feat-go"}, {"PR_BASE_SHA": broken_base, "PR_HEAD_SHA": broken_head, "PR_HEAD_REF": "feat-go"}, *({"PR_BASE_SHA": b, "PR_HEAD_SHA": h, "PR_HEAD_REF": "feat-go"} for b, h in bad_out_pairs))
            for wf_path, job in ROUTE_WORKFLOWS:
                doc = _load_yaml(wf_path)
                self.assertEqual(doc["jobs"][job]["steps"][0]["with"]["fetch-depth"], 0, wf_path.name)
                script = _step_by_id(doc, job, "go_route")["run"]
                for idx, (ov, want_rt) in enumerate(dual_cases):
                    with self.subTest(workflow=wf_path.name, dual=idx):
                        _git(repo, "checkout", "--detach", "-q", merge_sha)
                        out_f = Path(td) / f"{wf_path.stem}_dual_{idx}.out"
                        proc = _run_bash(script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_f), **ov))
                        self.assertEqual((proc.returncode, out_f.exists()), (0, True), f"{wf_path.name}[{idx}]: {proc.stderr}")
                        kv = _parse_kv_output(out_f)
                        self.assertEqual(_route_tuple(kv), want_rt, f"{wf_path.name}[{idx}]: {proc.stderr}")
                        if wf_path == CODEQL_WORKFLOW:
                            self.assertEqual(_parse_codeql_matrix(kv["matrix"]), _expected_codeql_matrix(), f"{wf_path.name}[{idx}]")
                for idx, bad in enumerate(bad_cases):
                    with self.subTest(workflow=wf_path.name, bad=idx):
                        _git(repo, "checkout", "--detach", "-q", merge_sha)
                        bad_out = Path(td) / f"{wf_path.stem}_bad_{idx}.out"
                        self.assertEqual((_run_bash(script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(bad_out), **bad)).returncode != 0, bad_out.exists()), (True, False), f"{wf_path.name}[bad_{idx}]")

    def test_five_workflows_recognize_legacy_selector_blob(self) -> None:
        if subprocess.run(["git", "cat-file", "-e", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, check=False).returncode != 0:
            self.skipTest("legacy selector blob absent from shallow clone")
        legacy_bytes = subprocess.run(["git", "cat-file", "blob", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, stdout=subprocess.PIPE, check=True).stdout
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, _, merge_sha = _setup_origin_route_repo(td, selector_bytes=legacy_bytes)
            self.assertEqual((_git(repo, "rev-parse", f"{base_sha}:tools/ci_test_relevance.py"), merge_sha != head_go), (LEGACY_SELECTOR_BLOB, True))
            kvs: dict[str, dict[str, str]] = {}
            for wf_path, job in ROUTE_WORKFLOWS:
                out_f = Path(td) / f"{wf_path.stem}.out"
                proc = _run_bash(_step_by_id(_load_yaml(wf_path), job, "go_route")["run"], cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, PR_HEAD_SHA=head_go, PR_HEAD_REF="feat-go", GITHUB_OUTPUT=str(out_f)))
                self.assertEqual(proc.returncode, 0, f"{wf_path.name}: {proc.stderr}")
                kvs[wf_path.stem] = _parse_kv_output(out_f)
            dep = kvs["dependency-submission"]
            self.assertEqual(([_route_tuple(kvs[p.stem]) for p, _ in ROUTE_WORKFLOWS], _parse_codeql_matrix(kvs["codeql"]["matrix"]), dep["detectors_categories"], dep["correlator"], dep["fail_on_empty"], dep["snapshot_sha"], dep["snapshot_ref"]), ([("false", base_sha, head_go, merge_sha)] * 5, _expected_codeql_matrix(), "Cargo,GoMod", "repo-manifests", "false", "", ""))


if __name__ == "__main__":
    unittest.main()
