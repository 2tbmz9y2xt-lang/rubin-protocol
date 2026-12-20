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

try:
    import yaml
except ImportError:
    yaml = None

_NEED_YAML = unittest.skipUnless(yaml is not None, "PyYAML is required for workflow YAML cutover tests")

REPO_ROOT = Path(__file__).resolve().parents[2]
_WF = REPO_ROOT / ".github" / "workflows"
CI_WORKFLOW, COVERAGE_WORKFLOW, PERF_WORKFLOW, CODEQL_WORKFLOW, DEPSUB_WORKFLOW = (_WF / n for n in ("ci.yml", "codacy-coverage.yml", "runtime-perf-guardrails.yml", "codeql.yml", "dependency-submission.yml"))
COVERAGE_SCRIPT, PERF_SUITE, COMPARE_PERF, SELECTOR_PATH, LEGACY_SELECTOR_BLOB = REPO_ROOT / "scripts/run-codacy-coverage.sh", REPO_ROOT / "scripts/runtime_perf/run_runtime_perf_suite.sh", REPO_ROOT / "scripts/runtime_perf/compare_runtime_perf.py", REPO_ROOT / "tools/ci_test_relevance.py", "c2de2ecc28f7a693dd382d7eb2fe92a8e279ab12"
GO_PERF_BENCHMARKS = ("BenchmarkMempoolAddTx", "BenchmarkMempoolRelayMetadata", "BenchmarkMinerBuildContext", "BenchmarkCloneChainState", "BenchmarkCopyUtxoSet", "BenchmarkConnectBlockWithSuiteContext", "BenchmarkConnectBlockParallelSigsWithSuiteContext")

SEVEN_JOBS, MDBX_REQUIRED, NODE_RACE_REQUIRED = ("policy", "security_ai", "formal", "test", "formal_refinement", "conformance_fixtures_drift", "go_race_node"), ("TestTreeRootReadCandidate", "TestTreeRootReadConcurrentEvidenceRaceV1", "TestTreeRootReadConcurrentExpiryV1", "TestTreeRootReadExpiredReaderV1", "TestTreeRootReadFailurePreservationV1", "TestTreeRootReadGenesisV1", "TestTreeRootReadOutcomeV1", "TestTreeRootReadRecordBoundaryV1", "TestTreeRootReadV1"), ("TestMempoolAddTxWaitsForChainStateWriter", "TestMempoolAddTxRejectsWhenWriterInvalidatesSnapshotBeforeAdmission", "TestMempoolAddTxWaitsForPolicyWriterBeforeSnapshot", "TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool", "TestApplyBlockWithReorgRollbackRestoresMempoolAfterPersistFailure")
MDBX_TAGGED, POLICY_STEPS, FORMAL_STEPS = MDBX_REQUIRED + ("TestTreeRootReadFaultV1",), ("go_route", "sensitive_files", "pv_doc", "mainnet_genesis", "keygen_profile", "legacy_exposure", "openssl_cve", "tools_tests", "consensus_openssl"), ("lean_checks", "formal_coverage", "formal_bridge", "formal_claims", "formal_risk", "map_determinism")
REFINEMENT_STEPS, TEST_COMMON_STEPS = ("openssl", "openssl_pq", "setup_go", "go_trace", "lean_expected", "lean_staleness", "lean_build", "refinement_run"), ("openssl_pq", "fips_preflight", "setup_go", "mldsa_smoke", "setup_node", "go_fmt", "conformance_go_fmt", "go_tests", "conformance_go_tests", "go_vet", "conformance_go_vet", "simplicity_drift", "node_parity")
TEST_DUAL_STEPS, TEST_GO_STEPS = ("rust_toolchain", "rust_cache_identity", "cache_cargo_registry", "cache_rust_target", "rust_fmt", "rust_tests", "rust_clippy", "rust_parity"), ("go_cv_full", "go_cv_pv", "go_fuzz_inventory", "go_mdbx_fixture")
ROUTE_ENV = {"EVENT_NAME": "${{ github.event_name }}", "REPO_FULL_NAME": "${{ github.repository }}", "EVENT_SHA": "${{ github.sha }}", "PR_BASE_REF": "${{ github.event.pull_request.base.ref }}", "PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}", "PR_HEAD_SHA": "${{ github.event.pull_request.head.sha }}", "PR_HEAD_REPO": "${{ github.event.pull_request.head.repo.full_name }}"}
ROUTE_WORKFLOWS = ((CI_WORKFLOW, "policy"), (COVERAGE_WORKFLOW, "coverage"), (PERF_WORKFLOW, "runtime-perf"), (CODEQL_WORKFLOW, "classify"), (DEPSUB_WORKFLOW, "dependency-submission"))
CODEQL_MATRIX = (("go", "autobuild"), ("rust", "none"), ("actions", "none"))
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
def _pr_route_env(td: str, base_sha: str, event_sha: str, **extra: str) -> dict[str, str]:
    return {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": event_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol", **extra}
def _commit_broken_pair(repo: Path, base_sha: str, selector_src: str = "raise SystemExit(1)\n") -> tuple[str, str]:
    _git(repo, "checkout", "--detach", "-q", base_sha)
    return _commit_files(repo, {"tools/ci_test_relevance.py": selector_src}, "broken"), _commit_files(repo, {"clients/go/a.go": "package a\n// broken\n"}, "broken head")
def _setup_origin_route_repo(td: str, selector_bytes: bytes | None = None) -> tuple[Path, str, str, str, str]:
    root = Path(td).resolve()
    origin, repo = root / "origin.git", root / "repo"
    for cwd, args in ((root, ("init", "--bare", "-q", str(origin))), (root, ("init", "-q", str(repo))), (repo, ("remote", "add", "origin", str(origin)))):
        _git(cwd, *args)
    (repo / "tools").mkdir(parents=True)
    (repo / "tools" / "ci_test_relevance.py").write_bytes(SELECTOR_PATH.read_bytes() if selector_bytes is None else selector_bytes)
    _git(repo, "add", "tools/ci_test_relevance.py")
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
def _default_steps(job: str, *, go_only: bool, run_formal: bool, run_test: bool, relay_trusted: bool, cargo_hit: bool) -> tuple[dict[str, str], dict[str, str]]:
    dual, f_st = not go_only, _outcome(run_formal)
    return {
        "policy": ({s: "success" for s in POLICY_STEPS}, {}),
        "security_ai": ({"setup_go": "success", "install_semgrep": "success", "install_go_tools": "success", "precheck": "success", "rust_toolchain": _outcome(dual), "cache_cargo_audit": _outcome(dual), "install_cargo_audit": _outcome(dual and not cargo_hit)}, {"cache_cargo_audit_hit": "true" if (dual and cargo_hit) else ""}),
        "formal": ({"formal_gate": "success", **{s: f_st for s in FORMAL_STEPS}}, {"run_formal": "true" if run_formal else "false"}),
        "formal_refinement": ({"formal_gate": "success", **{s: f_st for s in REFINEMENT_STEPS}}, {"run_formal": "true" if run_formal else "false"}),
        "conformance_fixtures_drift": ({"openssl_pq": "success", "setup_go": "success", "drift": "success"}, {}),
        "go_race_node": ({"openssl_pq": "success", "setup_go": "success", "node_race": "success", "mdbx_list": _outcome(go_only), "mdbx_race": "success"}, {"mdbx_has_all_required": "true" if go_only else "", "mdbx_missing_tests": "", "mdbx_discovered_tests": ",".join(MDBX_REQUIRED) if go_only else ""}),
        "test": ({"test_gate": "success", "strict_json": "success", **{s: _outcome(run_test and relay_trusted) for s in ("relay_key", "relay_checkout", "relay_sha256")}, **{s: _outcome(run_test) for s in TEST_COMMON_STEPS}, **{s: _outcome(run_test and dual) for s in TEST_DUAL_STEPS}, **{s: _outcome(run_test and go_only) for s in TEST_GO_STEPS}}, {"run_test": "true" if run_test else "false", "relay_trusted": "true" if relay_trusted else "false"}),
    }[job]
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
def _build_validator_env(doc: dict, repo: Path, meta: dict[str, str], *, go_only: bool, run_formal: bool = True, run_test: bool = True, relay_trusted: bool = True, cargo_hit: bool = False, step_overrides: dict[str, dict[str, str]] | None = None, extra_overrides: dict[str, dict[str, str]] | None = None) -> dict[str, str]:
    rf_str = "true" if run_formal else "false"
    val_env = {**os.environ, "EXPECTED_RUN_ID": meta["RUN_ID"], "EXPECTED_RUN_ATTEMPT": meta["RUN_ATTEMPT"], "POLICY_GO_ONLY": meta["GO_ONLY"], "POLICY_BASE_SHA": meta["BASE_SHA"], "POLICY_HEAD_SHA": meta["HEAD_SHA"], "POLICY_EVENT_SHA": meta["EVENT_SHA"], "OUTPUT_formal_run_formal": rf_str, "OUTPUT_formal_refinement_run_formal": rf_str, "OUTPUT_test_run_test": "true" if run_test else "false"}
    for job in SEVEN_JOBS:
        steps, extra = _default_steps(job, go_only=go_only, run_formal=run_formal, run_test=run_test, relay_trusted=relay_trusted, cargo_hit=cargo_hit)
        steps.update((step_overrides or {}).get(job, {}))
        extra.update((extra_overrides or {}).get(job, {}))
        val_env[f"RESULT_{job}"] = "success"
        val_env[f"SUMMARY_{job}"] = _produce_summary(doc, job, repo, meta, steps, extra)["summary"]
    return val_env


@_NEED_YAML
class GoCiCutoverWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = _load_yaml(CI_WORKFLOW)
        cls.validator_script = _step_by_name(cls.doc, "validator", "Enforce validator-gate dependencies")["run"]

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
        job_specs = {"policy": ({"go_only": "${{ steps.go_route.outputs.go_only }}", "base_sha": "${{ steps.go_route.outputs.base_sha }}", "head_sha": "${{ steps.go_route.outputs.head_sha }}", "event_sha": "${{ steps.go_route.outputs.event_sha }}", "run_attempt": "${{ steps.summary.outputs.run_attempt }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in POLICY_STEPS}, {}), "security_ai": ({"summary": "${{ steps.summary.outputs.summary }}"}, {**{s: s for s in ("setup_go", "rust_toolchain", "install_semgrep", "install_go_tools", "install_cargo_audit", "precheck")}, "cache_cargo_audit": "cache-cargo-audit-sec"}, {"cache_cargo_audit_hit": "${{ steps.cache-cargo-audit-sec.outputs.cache-hit }}"}), "formal": ({"run_formal": "${{ steps.formal_gate.outputs.run_formal }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("formal_gate",) + FORMAL_STEPS}, {"run_formal": "${{ steps.formal_gate.outputs.run_formal }}"}), "test": ({"run_test": "${{ steps.test_gate.outputs.run_test }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("test_gate", "strict_json", "relay_key", "relay_checkout", "relay_sha256") + TEST_COMMON_STEPS + TEST_DUAL_STEPS + TEST_GO_STEPS}, {"run_test": "${{ steps.test_gate.outputs.run_test }}", "relay_trusted": relay_expr}), "formal_refinement": ({"run_formal": "${{ steps.formal_gate.outputs.run_formal }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("formal_gate",) + REFINEMENT_STEPS}, {"run_formal": "${{ steps.formal_gate.outputs.run_formal }}"}), "conformance_fixtures_drift": ({"summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("openssl_pq", "setup_go", "drift")}, {}), "go_race_node": ({"summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("openssl_pq", "setup_go", "node_race", "mdbx_list", "mdbx_race")}, {"mdbx_has_all_required": "${{ steps.mdbx_list.outputs.has_all_required }}", "mdbx_missing_tests": "${{ steps.mdbx_list.outputs.missing_tests }}", "mdbx_discovered_tests": "${{ steps.mdbx_list.outputs.discovered_tests }}"})}
        for job, (want_out, step_map, extras) in job_specs.items():
            summary, src = _step_by_id(self.doc, job, "summary"), ("steps.go_route.outputs" if job == "policy" else "needs.policy.outputs")
            want_env = {"JOB_NAME": job, "GO_ONLY": f"${{{{ {src}.go_only }}}}", "BASE_SHA": f"${{{{ {src}.base_sha }}}}", "HEAD_SHA": f"${{{{ {src}.head_sha }}}}", "EVENT_SHA": f"${{{{ {src}.event_sha }}}}", "RUN_ID": "${{ github.run_id }}", "RUN_ATTEMPT": "${{ github.run_attempt }}", **{f"RUBIN_STEP_{k}": f"${{{{ steps.{sid}.outcome }}}}" for k, sid in step_map.items()}, **{f"RUBIN_EXTRA_{k}": v for k, v in extras.items()}}
            self.assertEqual((self.doc["jobs"][job]["outputs"], summary.get("if"), summary["env"]), (want_out, "always()", want_env))
        mdbx_race = _step_by_id(self.doc, "go_race_node", "mdbx_race")
        val_env = {"EXPECTED_RUN_ID": "${{ github.run_id }}", "EXPECTED_RUN_ATTEMPT": "${{ github.run_attempt }}", "POLICY_GO_ONLY": "${{ needs.policy.outputs.go_only }}", "POLICY_BASE_SHA": "${{ needs.policy.outputs.base_sha }}", "POLICY_HEAD_SHA": "${{ needs.policy.outputs.head_sha }}", "POLICY_EVENT_SHA": "${{ needs.policy.outputs.event_sha }}", "OUTPUT_formal_run_formal": "${{ needs.formal.outputs.run_formal }}", "OUTPUT_formal_refinement_run_formal": "${{ needs.formal_refinement.outputs.run_formal }}", "OUTPUT_test_run_test": "${{ needs.test.outputs.run_test }}", **{f"RESULT_{j}": f"${{{{ needs.{j}.result }}}}" for j in SEVEN_JOBS}, **{f"SUMMARY_{j}": f"${{{{ needs.{j}.outputs.summary }}}}" for j in SEVEN_JOBS}}
        self.assertEqual((mdbx_race.get("if"), mdbx_race["env"], _step_by_name(self.doc, "validator", "Enforce validator-gate dependencies")["env"]), ("needs.policy.outputs.go_only != 'true' || steps.mdbx_list.outputs.has_all_required == 'true'", {"GO_ONLY": "${{ needs.policy.outputs.go_only }}", "DISCOVERED_TESTS": "${{ steps.mdbx_list.outputs.discovered_tests }}"}, val_env))
        self.assertEqual((_step_by_id(self.doc, "security_ai", "rust_toolchain").get("if"), _step_by_id(self.doc, "security_ai", "cache-cargo-audit-sec").get("if"), _step_by_id(self.doc, "security_ai", "install_cargo_audit").get("if"), _step_by_id(self.doc, "go_race_node", "mdbx_list").get("if"), self.doc["jobs"]["validator"].get("if"), "--go-only" in _step_by_id(self.doc, "test", "go_cv_full")["run"], "--only-gates CV-PV-CACHE CV-PV-CURSOR CV-PV-DA CV-PV-DAG CV-PV-ERR CV-PV-MIXED CV-PV-STRESS" in _step_by_id(self.doc, "test", "go_cv_pv")["run"], "scripts/ci/run_fuzz_stage2.sh --check-inventory" in _step_by_id(self.doc, "test", "go_fuzz_inventory")["run"], "-tags=rubin_mdbx_fixture" in _step_by_id(self.doc, "test", "go_mdbx_fixture")["run"]), ("needs.policy.outputs.go_only != 'true'", "needs.policy.outputs.go_only != 'true'", "needs.policy.outputs.go_only != 'true' && steps.cache-cargo-audit-sec.outputs.cache-hit != 'true'", "needs.policy.outputs.go_only == 'true'", "${{ always() }}", True, True, True, True))
        routed = (("policy", "consensus_openssl"), ("security_ai", "precheck"), ("test", "fips_preflight"), ("test", "mldsa_smoke"), ("test", "go_tests"), ("test", "conformance_go_tests"), ("test", "node_parity"), ("go_race_node", "node_race"), ("conformance_fixtures_drift", "drift"))
        self.assertEqual((_step_by_id(self.doc, "policy", "go_route")["env"], _step_by_id(self.doc, "policy", "consensus_openssl")["env"]["GO_ROUTE_BASE_SHA"], [_step_by_id(self.doc, j, s)["env"]["GO_ONLY"] for j, s in routed]), (ROUTE_ENV, "${{ steps.go_route.outputs.base_sha }}", ["${{ steps.go_route.outputs.go_only }}" if j == "policy" else "${{ needs.policy.outputs.go_only }}" for j, _ in routed]))

    def test_validator_accepts_go_only_and_dual_runs_from_producer_summaries(self) -> None:
        scenarios = ((True, True, True, True, False, False), (True, False, True, False, False, False), (False, True, True, True, False, False), (False, False, True, False, True, False), (False, False, False, False, True, False), (False, False, True, True, False, True))
        for go_only, run_formal, run_test, relay_trusted, cargo_hit, is_push in scenarios:
            with self.subTest(go_only=go_only, run_formal=run_formal, run_test=run_test, cargo_hit=cargo_hit, is_push=is_push), tempfile.TemporaryDirectory() as td:
                repo, meta, _, event_sha = self._make_meta_and_repo(td, go_only=go_only)
                if is_push:
                    meta = {**meta, "BASE_SHA": "", "HEAD_SHA": event_sha}
                proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=go_only, run_formal=run_formal, run_test=run_test, relay_trusted=relay_trusted, cargo_hit=cargo_hit))
                self.assertEqual((proc.returncode, "validator gate passed" in proc.stdout), (0, True), proc.stderr)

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
                    proc = _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag})
                    self.assertEqual((proc.returncode, log.read_text(encoding="utf-8").splitlines(), _run_bash(script, cwd=ws, env={**base_env, "GO_ONLY": go_flag, "STUB_RC": "1"}).returncode != 0), (0, [expected], True), f"{job}:{sid} go={go_flag} {proc.stderr}")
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
            for tag, ov, want_rt, want_co in (("go", {"PR_HEAD_SHA": head_go}, ("true", base_sha, head_go, merge_sha), head_go), ("mix", {"PR_HEAD_SHA": head_mix}, ("false", base_sha, head_mix, merge_sha), merge_sha), ("push", {"EVENT_NAME": "push", "PR_HEAD_SHA": ""}, ("false", "", merge_sha, merge_sha), merge_sha)):
                _git(repo, "checkout", "--detach", "-q", merge_sha)
                out_f = Path(td) / f"{tag}.out"
                self.assertEqual((_run_bash(go_route_script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_f), **ov)).returncode, _route_tuple(_parse_kv_output(out_f)), _git(repo, "rev-parse", "HEAD")), (0, want_rt, want_co))

    def test_formal_gates_classify_verified_base_and_preserve_dual(self) -> None:
        want_env = {"GO_ONLY": "${{ needs.policy.outputs.go_only }}", "BASE_SHA": "${{ needs.policy.outputs.base_sha }}", "HEAD_SHA": "${{ needs.policy.outputs.head_sha }}"}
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
                    proc = _run_bash(script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out_f), "GITHUB_EVENT_NAME": ev, "GITHUB_BASE_REF": bref, "GO_ONLY": go_flag, "BASE_SHA": base_arg, "HEAD_SHA": head_arg})
                    self.assertEqual((proc.returncode, _parse_kv_output(out_f)["run_formal"] if out_f.exists() else "", _git(repo, "rev-parse", "refs/remotes/origin/main"), _git(repo, "for-each-ref", "--format=%(refname)", "refs/remotes/origin/")), (0, want_map[j], origin_main, "refs/remotes/origin/main"), f"{j}:{tag} {proc.stderr}")
            _git(repo, "update-ref", "refs/remotes/origin/main", m_lean)
            _git(repo, "checkout", "--detach", "-q", h_node)
            neg_base = {**os.environ, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main", "GO_ONLY": "true", "BASE_SHA": b_sha, "HEAD_SHA": h_node}
            neg_cases = (({"HEAD_SHA": h_cons}, "mismatch"), ({"BASE_SHA": "bad"}, "invalid"), ({"BASE_SHA": ""}, "invalid"), ({"BASE_SHA": "0" * 40}, "mismatch"), ({"BASE_SHA": m_lean}, "not ancestor"), ({"GITHUB_EVENT_NAME": "push"}, "invalid"), ({"GO_ONLY": ""}, "invalid GO_ONLY"), ({"GO_ONLY": "maybe"}, "invalid GO_ONLY"))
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
        self.assertEqual(([s.get("if") for s in steps if (s.get("name") in rust_names) or str(s.get("uses", "")).startswith("dtolnay/rust-toolchain@")], [s.get("name") for s in (gen_go, upload_go, report_go, final_go)], gen_go.get("if"), gen_go["env"], upload_go.get("if"), _pinned_action(str(upload_go.get("uses"))), upload_go["with"], report_go.get("if"), report_go["env"], final_go.get("if"), final_go["env"], [_step_by_name(self.cov_doc, "coverage", n).get("if") for n in ("Generate coverage artifacts", "Upload coverage artifacts", "Upload to Codacy")], _step_by_id(self.cov_doc, "coverage", "go_route")["env"], "clients/go/coverage.out" in dual_path, "clients/rust/lcov.info" in dual_path, probe_in["type"], probe_in["required"], probe_in["default"], bool(probe_in.get("description")), probe_step.get("name"), probe_step.get("if"), probe_step.get("env"), "secrets." in probe_blob, "CODACY_API_TOKEN" in probe_blob), ([dual_if] * 6, ["Generate Go coverage profile", "Upload Go coverage artifact", "Report Go coverage to Codacy", "Finalize Go coverage on Codacy"], "steps.go_route.outputs.go_only == 'true'", {"EXPECTED_HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success'", "actions/upload-artifact", {"name": "codacy-coverage-${{ steps.go_route.outputs.head_sha }}-${{ github.run_id }}-${{ github.run_attempt }}", "path": "clients/go/coverage.out", "if-no-files-found": "error", "retention-days": 7}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success' && steps.upload_go.outcome == 'success'", {**codacy_base, "EXPECTED_GO_SHA256": "${{ steps.gen_go.outputs.go_sha256 }}"}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success' && steps.upload_go.outcome == 'success' && steps.report_go.outcome == 'success'", codacy_base, [dual_if] * 3, ROUTE_ENV, True, True, "boolean", False, False, True, "Isolated Go coverage probe", "github.event_name == 'workflow_dispatch' && inputs.go_only_isolated_probe == true", None, False, False))

    @_NEED_YAML
    def test_coverage_workflow_route_and_gen_go_step(self) -> None:
        route_script, gen_script = _step_by_id(self.cov_doc, "coverage", "go_route")["run"], _step_by_id(self.cov_doc, "coverage", "gen_go")["run"]
        self.assertIn(LEGACY_SELECTOR_BLOB, route_script)
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            log, valid_cov, gen_out, drift_out = Path(td) / "gen.log", VALID_GO_COV, Path(td) / "gen.out", Path(td) / "drift.out"
            for tag, co, ov, want_rt in (("go", head_go, {"PR_HEAD_SHA": head_go}, ("true", base_sha, head_go, merge_sha)), ("mix", head_mix, {"PR_HEAD_SHA": head_mix}, ("false", base_sha, head_mix, merge_sha)), ("push", merge_sha, {"EVENT_NAME": "push", "PR_HEAD_SHA": ""}, ("false", "", merge_sha, merge_sha))):
                _git(repo, "checkout", "--detach", "-q", co)
                out_f = Path(td) / f"{tag}.out"
                self.assertEqual((_run_bash(route_script, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_f), **ov)).returncode, _route_tuple(_parse_kv_output(out_f)), merge_sha != head_go), (0, want_rt, True))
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
            repo, base_sha, head_go, _, merge_sha = _setup_origin_route_repo(td)
            mb_bin = Path(td) / "mb_bin"
            _write_exec(mb_bin / "git", f'#!/usr/bin/env bash\nif [[ "${{1:-}}" == "merge-base" ]]; then exit 128; fi\nexec "{shutil.which("git")}" "$@"\n')
            _git(repo, "checkout", "-q", "-b", "feat-selfgrant", base_sha)
            fake_sel = "#!/usr/bin/env python3\nimport os, pathlib\npathlib.Path(os.environ['GITHUB_OUTPUT']).write_text('go_only=true\\n', encoding='utf-8')\n"
            fake_h = _commit_files(repo, {"clients/rust/lib.rs": "pub fn z() {}\n", "tools/ci_test_relevance.py": fake_sel, "typing.py": "raise SystemExit(99)\n", "unicodedata.py": "raise SystemExit(99)\n"}, "selfgrant")
            _git(repo, "push", "-q", "origin", "feat-selfgrant")
            broken_base, broken_head = _commit_broken_pair(repo, base_sha)
            bad_out_pairs = tuple(_commit_broken_pair(repo, base_sha, f"import os, pathlib\npathlib.Path(os.environ['GITHUB_OUTPUT']).write_text({txt!r}, encoding='utf-8')\n") for txt in ("", "run_test=true\n", "go_only=true\n\n", "go_only=false\ngo_only=true\n"))
            dual_cases = (({"PR_HEAD_SHA": fake_h, "PR_HEAD_REF": "feat-selfgrant", "PYTHONPATH": "."}, ("false", base_sha, fake_h, merge_sha)), ({"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PR_HEAD_REPO": "fork/rubin-protocol"}, ("false", base_sha, head_go, merge_sha)), ({"REPO_FULL_NAME": "fork/rubin-protocol", "PR_HEAD_REPO": "fork/rubin-protocol", "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, ("false", base_sha, head_go, merge_sha)), ({"EVENT_NAME": "push", "PR_HEAD_SHA": "", "PR_HEAD_REF": ""}, ("false", "", merge_sha, merge_sha)), ({"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PR_BASE_REF": "dev"}, ("false", base_sha, head_go, merge_sha)), ({"PR_BASE_SHA": merge_sha, "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"}, ("false", merge_sha, head_go, merge_sha)))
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
