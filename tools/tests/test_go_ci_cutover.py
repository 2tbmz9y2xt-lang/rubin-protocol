#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
COVERAGE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "codacy-coverage.yml"
COVERAGE_SCRIPT = REPO_ROOT / "scripts" / "run-codacy-coverage.sh"
PERF_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "runtime-perf-guardrails.yml"
PERF_SUITE = REPO_ROOT / "scripts" / "runtime_perf" / "run_runtime_perf_suite.sh"
CODEQL_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "codeql.yml"
DEPSUB_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "dependency-submission.yml"
SELECTOR_PATH = REPO_ROOT / "tools" / "ci_test_relevance.py"
LEGACY_SELECTOR_BLOB = "c2de2ecc28f7a693dd382d7eb2fe92a8e279ab12"

SEVEN_JOBS = ("policy", "security_ai", "formal", "test", "formal_refinement", "conformance_fixtures_drift", "go_race_node")
MDBX_REQUIRED = (
    "TestTreeRootReadCandidate", "TestTreeRootReadConcurrentEvidenceRaceV1", "TestTreeRootReadConcurrentExpiryV1",
    "TestTreeRootReadExpiredReaderV1", "TestTreeRootReadFailurePreservationV1", "TestTreeRootReadGenesisV1",
    "TestTreeRootReadOutcomeV1", "TestTreeRootReadRecordBoundaryV1", "TestTreeRootReadV1",
)
MDBX_TAGGED = MDBX_REQUIRED + ("TestTreeRootReadFaultV1",)
NODE_RACE_REQUIRED = (
    "TestMempoolAddTxWaitsForChainStateWriter", "TestMempoolAddTxRejectsWhenWriterInvalidatesSnapshotBeforeAdmission",
    "TestMempoolAddTxWaitsForPolicyWriterBeforeSnapshot", "TestApplyBlockWithReorgRequeuesDisconnectedTransactionsIntoMempool",
    "TestApplyBlockWithReorgRollbackRestoresMempoolAfterPersistFailure",
)
POLICY_STEPS = ("go_route", "sensitive_files", "pv_doc", "mainnet_genesis", "keygen_profile", "legacy_exposure", "openssl_cve", "tools_tests", "consensus_openssl")
FORMAL_STEPS = ("lean_checks", "formal_coverage", "formal_bridge", "formal_claims", "formal_risk", "map_determinism")
REFINEMENT_STEPS = ("openssl", "openssl_pq", "setup_go", "go_trace", "lean_expected", "lean_staleness", "lean_build", "refinement_run")
TEST_COMMON_STEPS = (
    "openssl_pq", "fips_preflight", "setup_go", "mldsa_smoke", "setup_node", "go_fmt", "conformance_go_fmt",
    "go_tests", "conformance_go_tests", "go_vet", "conformance_go_vet", "simplicity_drift", "node_parity",
)
TEST_DUAL_STEPS = ("rust_toolchain", "rust_cache_identity", "cache_cargo_registry", "cache_rust_target", "rust_fmt", "rust_tests", "rust_clippy", "rust_parity")
TEST_GO_STEPS = ("go_cv_full", "go_cv_pv", "go_fuzz_inventory", "go_mdbx_fixture")


def _load_ci() -> dict:
    return yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))

def _step_by_id(doc: dict, job: str, step_id: str) -> dict:
    return next(step for step in doc["jobs"][job]["steps"] if step.get("id") == step_id)

def _step_by_name(doc: dict, job: str, name: str) -> dict:
    return next(step for step in doc["jobs"][job]["steps"] if step.get("name") == name)

def _parse_kv_output(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())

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

def _ndjson_passes(names: tuple[str, ...]) -> str:
    return "\n".join(json.dumps({"Action": "pass", "Test": name}, separators=(",", ":"), allow_nan=False) for name in names) + "\n"

def _outcome(active: bool) -> str:
    return "success" if active else "skipped"

def _security_defaults(go_only: bool, cargo_hit: bool) -> tuple[dict[str, str], dict[str, str]]:
    dual = not go_only
    steps = {
        "setup_go": "success", "install_semgrep": "success", "install_go_tools": "success", "precheck": "success",
        "rust_toolchain": _outcome(dual), "cache_cargo_audit": _outcome(dual), "install_cargo_audit": _outcome(dual and not cargo_hit),
    }
    return steps, {"cache_cargo_audit_hit": "true" if (dual and cargo_hit) else ""}

def _formal_defaults(step_names: tuple[str, ...], run_formal: bool) -> tuple[dict[str, str], dict[str, str]]:
    state = _outcome(run_formal)
    return {"formal_gate": "success", **{s: state for s in step_names}}, {"run_formal": "true" if run_formal else "false"}

def _race_defaults(go_only: bool) -> tuple[dict[str, str], dict[str, str]]:
    steps = {"openssl_pq": "success", "setup_go": "success", "node_race": "success", "mdbx_list": _outcome(go_only), "mdbx_race": "success"}
    extra = {"mdbx_has_all_required": "true" if go_only else "", "mdbx_missing_tests": "", "mdbx_discovered_tests": ",".join(MDBX_REQUIRED) if go_only else ""}
    return steps, extra

def _test_defaults(go_only: bool, run_test: bool, relay_trusted: bool) -> tuple[dict[str, str], dict[str, str]]:
    steps = {"test_gate": "success", "strict_json": "success"}
    steps.update({s: _outcome(run_test and relay_trusted) for s in ("relay_key", "relay_checkout", "relay_sha256")})
    steps.update({s: _outcome(run_test) for s in TEST_COMMON_STEPS})
    steps.update({s: _outcome(run_test and not go_only) for s in TEST_DUAL_STEPS})
    steps.update({s: _outcome(run_test and go_only) for s in TEST_GO_STEPS})
    return steps, {"run_test": "true" if run_test else "false", "relay_trusted": "true" if relay_trusted else "false"}

def _default_steps(job: str, *, go_only: bool, run_formal: bool, run_test: bool, relay_trusted: bool, cargo_hit: bool) -> tuple[dict[str, str], dict[str, str]]:
    if job == "policy":
        return {s: "success" for s in POLICY_STEPS}, {}
    if job == "security_ai":
        return _security_defaults(go_only, cargo_hit)
    if job == "formal":
        return _formal_defaults(FORMAL_STEPS, run_formal)
    if job == "formal_refinement":
        return _formal_defaults(REFINEMENT_STEPS, run_formal)
    if job == "conformance_fixtures_drift":
        return {"openssl_pq": "success", "setup_go": "success", "drift": "success"}, {}
    if job == "go_race_node":
        return _race_defaults(go_only)
    return _test_defaults(go_only, run_test, relay_trusted)

def _produce_summary(doc: dict, job: str, repo: Path, meta: dict[str, str], steps: dict[str, str], extra: dict[str, str]) -> dict[str, str]:
    script = _step_by_id(doc, job, "summary")["run"]
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "github.out"
        env = {**os.environ, "GITHUB_OUTPUT": str(out), "JOB_NAME": job, **meta}
        env.update({f"RUBIN_STEP_{k}": v for k, v in steps.items()})
        env.update({f"RUBIN_EXTRA_{k}": v for k, v in extra.items()})
        proc = _run_bash(script, cwd=repo, env=env)
        if proc.returncode != 0:
            raise AssertionError(f"summary step failed for {job}: {proc.stderr}")
        return _parse_kv_output(out)

def _apply_overrides(target: dict[str, str], overrides: dict[str, dict[str, str]] | None, job: str) -> None:
    if overrides and job in overrides:
        target.update(overrides[job])

def _build_validator_env(
    doc: dict, repo: Path, meta: dict[str, str], *, go_only: bool,
    run_formal: bool = True, run_test: bool = True, relay_trusted: bool = True,
    cargo_hit: bool = False, step_overrides: dict[str, dict[str, str]] | None = None,
    extra_overrides: dict[str, dict[str, str]] | None = None,
) -> dict[str, str]:
    rf_str = "true" if run_formal else "false"
    val_env = {
        **os.environ, "EXPECTED_RUN_ID": meta["RUN_ID"], "EXPECTED_RUN_ATTEMPT": meta["RUN_ATTEMPT"],
        "POLICY_GO_ONLY": meta["GO_ONLY"], "POLICY_BASE_SHA": meta["BASE_SHA"], "POLICY_HEAD_SHA": meta["HEAD_SHA"],
        "POLICY_EVENT_SHA": meta["EVENT_SHA"], "OUTPUT_formal_run_formal": rf_str,
        "OUTPUT_formal_refinement_run_formal": rf_str, "OUTPUT_test_run_test": "true" if run_test else "false",
    }
    for job in SEVEN_JOBS:
        steps, extra = _default_steps(job, go_only=go_only, run_formal=run_formal, run_test=run_test, relay_trusted=relay_trusted, cargo_hit=cargo_hit)
        _apply_overrides(steps, step_overrides, job)
        _apply_overrides(extra, extra_overrides, job)
        val_env[f"RESULT_{job}"] = "success"
        val_env[f"SUMMARY_{job}"] = _produce_summary(doc, job, repo, meta, steps, extra)["summary"]
    return val_env


class GoCiCutoverWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = _load_ci()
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
        self.assertEqual(self.doc["jobs"]["validator"]["needs"], list(SEVEN_JOBS))
        checkout_ref = "${{ needs.policy.outputs.go_only == 'true' && needs.policy.outputs.head_sha || '' }}"
        self.assertEqual([self.doc["jobs"][j]["steps"][0]["with"]["ref"] for j in SEVEN_JOBS[1:]], [checkout_ref] * 6)
        relay_expr = "${{ github.repository == '2tbmz9y2xt-lang/rubin-protocol' && github.actor == '2tbmz9y2xt-lang' && github.triggering_actor == '2tbmz9y2xt-lang' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.user.login == '2tbmz9y2xt-lang')) }}"
        job_specs = {
            "policy": ({"go_only": "${{ steps.go_route.outputs.go_only }}", "base_sha": "${{ steps.go_route.outputs.base_sha }}", "head_sha": "${{ steps.go_route.outputs.head_sha }}", "event_sha": "${{ steps.go_route.outputs.event_sha }}", "run_attempt": "${{ steps.summary.outputs.run_attempt }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in POLICY_STEPS}, {}),
            "security_ai": ({"summary": "${{ steps.summary.outputs.summary }}"}, {**{s: s for s in ("setup_go", "rust_toolchain", "install_semgrep", "install_go_tools", "install_cargo_audit", "precheck")}, "cache_cargo_audit": "cache-cargo-audit-sec"}, {"cache_cargo_audit_hit": "${{ steps.cache-cargo-audit-sec.outputs.cache-hit }}"}),
            "formal": ({"run_formal": "${{ steps.formal_gate.outputs.run_formal }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("formal_gate",) + FORMAL_STEPS}, {"run_formal": "${{ steps.formal_gate.outputs.run_formal }}"}),
            "test": ({"run_test": "${{ steps.test_gate.outputs.run_test }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("test_gate", "strict_json", "relay_key", "relay_checkout", "relay_sha256") + TEST_COMMON_STEPS + TEST_DUAL_STEPS + TEST_GO_STEPS}, {"run_test": "${{ steps.test_gate.outputs.run_test }}", "relay_trusted": relay_expr}),
            "formal_refinement": ({"run_formal": "${{ steps.formal_gate.outputs.run_formal }}", "summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("formal_gate",) + REFINEMENT_STEPS}, {"run_formal": "${{ steps.formal_gate.outputs.run_formal }}"}),
            "conformance_fixtures_drift": ({"summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("openssl_pq", "setup_go", "drift")}, {}),
            "go_race_node": ({"summary": "${{ steps.summary.outputs.summary }}"}, {s: s for s in ("openssl_pq", "setup_go", "node_race", "mdbx_list", "mdbx_race")}, {"mdbx_has_all_required": "${{ steps.mdbx_list.outputs.has_all_required }}", "mdbx_missing_tests": "${{ steps.mdbx_list.outputs.missing_tests }}", "mdbx_discovered_tests": "${{ steps.mdbx_list.outputs.discovered_tests }}"}),
        }
        for job, (want_out, step_map, extras) in job_specs.items():
            summary, src = _step_by_id(self.doc, job, "summary"), ("steps.go_route.outputs" if job == "policy" else "needs.policy.outputs")
            want_env = {"JOB_NAME": job, "GO_ONLY": f"${{{{ {src}.go_only }}}}", "BASE_SHA": f"${{{{ {src}.base_sha }}}}", "HEAD_SHA": f"${{{{ {src}.head_sha }}}}", "EVENT_SHA": f"${{{{ {src}.event_sha }}}}", "RUN_ID": "${{ github.run_id }}", "RUN_ATTEMPT": "${{ github.run_attempt }}", **{f"RUBIN_STEP_{k}": f"${{{{ steps.{sid}.outcome }}}}" for k, sid in step_map.items()}, **{f"RUBIN_EXTRA_{k}": v for k, v in extras.items()}}
            self.assertEqual((self.doc["jobs"][job]["outputs"], summary.get("if"), summary["env"]), (want_out, "always()", want_env))
        mdbx_race = _step_by_id(self.doc, "go_race_node", "mdbx_race")
        val_env = {"EXPECTED_RUN_ID": "${{ github.run_id }}", "EXPECTED_RUN_ATTEMPT": "${{ github.run_attempt }}", "POLICY_GO_ONLY": "${{ needs.policy.outputs.go_only }}", "POLICY_BASE_SHA": "${{ needs.policy.outputs.base_sha }}", "POLICY_HEAD_SHA": "${{ needs.policy.outputs.head_sha }}", "POLICY_EVENT_SHA": "${{ needs.policy.outputs.event_sha }}", "OUTPUT_formal_run_formal": "${{ needs.formal.outputs.run_formal }}", "OUTPUT_formal_refinement_run_formal": "${{ needs.formal_refinement.outputs.run_formal }}", "OUTPUT_test_run_test": "${{ needs.test.outputs.run_test }}", **{f"RESULT_{j}": f"${{{{ needs.{j}.result }}}}" for j in SEVEN_JOBS}, **{f"SUMMARY_{j}": f"${{{{ needs.{j}.outputs.summary }}}}" for j in SEVEN_JOBS}}
        self.assertEqual((mdbx_race.get("if"), mdbx_race["env"], _step_by_name(self.doc, "validator", "Enforce validator-gate dependencies")["env"]), ("needs.policy.outputs.go_only != 'true' || steps.mdbx_list.outputs.has_all_required == 'true'", {"GO_ONLY": "${{ needs.policy.outputs.go_only }}", "DISCOVERED_TESTS": "${{ steps.mdbx_list.outputs.discovered_tests }}"}, val_env))
        for step_id in ("rust_toolchain", "cache-cargo-audit-sec", "install_cargo_audit"):
            self.assertIn("needs.policy.outputs.go_only != 'true'", _step_by_id(self.doc, "security_ai", step_id)["if"])
        self.assertIn("--go-only", _step_by_id(self.doc, "test", "go_cv_full")["run"])
        self.assertIn("--only-gates CV-PV-CACHE CV-PV-CURSOR CV-PV-DA CV-PV-DAG CV-PV-ERR CV-PV-MIXED CV-PV-STRESS", _step_by_id(self.doc, "test", "go_cv_pv")["run"])
        self.assertIn("scripts/ci/run_fuzz_stage2.sh --check-inventory", _step_by_id(self.doc, "test", "go_fuzz_inventory")["run"])
        self.assertIn("-tags=rubin_mdbx_fixture", _step_by_id(self.doc, "test", "go_mdbx_fixture")["run"])

    def test_validator_accepts_go_only_and_dual_runs_from_producer_summaries(self) -> None:
        scenarios = ((True, True, True, True, False), (True, False, True, False, False), (False, True, True, True, False), (False, False, True, False, True), (False, False, False, False, True))
        for go_only, run_formal, run_test, relay_trusted, cargo_hit in scenarios:
            with self.subTest(go_only=go_only, run_formal=run_formal, run_test=run_test, cargo_hit=cargo_hit):
                with tempfile.TemporaryDirectory() as td:
                    repo, meta, _, _ = self._make_meta_and_repo(td, go_only=go_only)
                    env = _build_validator_env(self.doc, repo, meta, go_only=go_only, run_formal=run_formal, run_test=run_test, relay_trusted=relay_trusted, cargo_hit=cargo_hit)
                    proc = _run_bash(self.validator_script, cwd=repo, env=env)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertIn("validator gate passed", proc.stdout)

    def test_validator_blocks_missing_job_stale_attempt_checkout_drift_and_contradictions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, meta, head_sha, event_sha = self._make_meta_and_repo(td, go_only=True)
            base_env = _build_validator_env(self.doc, repo, meta, go_only=True)
            proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, "RESULT_go_race_node": "", "SUMMARY_go_race_node": ""})
            self.assertEqual((proc.returncode, "go_race_node" in proc.stderr), (1, True))
            for bad_job, bad_res in (("test", "failure"), ("go_race_node", "cancelled")):
                proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, f"RESULT_{bad_job}": bad_res})
                self.assertEqual((proc.returncode, f"{bad_job}: job result={bad_res!r}" in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))

            stale_steps, stale_extra = _default_steps("test", go_only=True, run_formal=True, run_test=True, relay_trusted=True, cargo_hit=False)
            stale_summary = _produce_summary(self.doc, "test", repo, {**meta, "RUN_ATTEMPT": "1"}, stale_steps, stale_extra)["summary"]
            proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, "SUMMARY_test": stale_summary})
            self.assertEqual((proc.returncode, "run_attempt" in proc.stderr), (1, True))

            _git(repo, "checkout", "--detach", event_sha)
            drift_summary = _produce_summary(self.doc, "test", repo, meta, stale_steps, stale_extra)["summary"]
            proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, "SUMMARY_test": drift_summary})
            self.assertEqual((proc.returncode, "actual_checkout" in proc.stderr), (1, True))
            _git(repo, "checkout", "--detach", head_sha)

            for fjob in ("formal", "formal_refinement"):
                env_rf = _build_validator_env(self.doc, repo, meta, go_only=True, extra_overrides={fjob: {"run_formal": ""}})
                env_rf[f"OUTPUT_{fjob}_run_formal"] = ""
                proc = _run_bash(self.validator_script, cwd=repo, env=env_rf)
                self.assertEqual((proc.returncode, "run_formal" in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))

            proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, run_test=False))
            self.assertEqual((proc.returncode, "run_test" in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))

            proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=True, step_overrides={"security_ai": {"cache_cargo_audit": "success"}}))
            self.assertEqual((proc.returncode, "cache_cargo_audit" in proc.stderr, "actual_checkout" in proc.stderr), (1, True, False))

    def test_validator_rejects_single_step_failure_or_skip_across_producers(self) -> None:
        targets = (
            ("policy", POLICY_STEPS),
            ("security_ai", ("setup_go", "install_semgrep", "install_go_tools", "precheck")),
            ("formal", ("formal_gate",) + FORMAL_STEPS),
            ("formal_refinement", ("formal_gate",) + REFINEMENT_STEPS),
            ("conformance_fixtures_drift", ("openssl_pq", "setup_go", "drift")),
            ("go_race_node", ("openssl_pq", "setup_go", "node_race", "mdbx_list", "mdbx_race")),
            ("test", ("test_gate", "strict_json", "relay_key", "relay_checkout", "relay_sha256") + TEST_COMMON_STEPS + TEST_GO_STEPS),
        )
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, _ = self._make_meta_and_repo(td, go_only=True)
            base_env = _build_validator_env(self.doc, repo, meta, go_only=True)
            for job, step_names in targets:
                steps, extra = _default_steps(job, go_only=True, run_formal=True, run_test=True, relay_trusted=True, cargo_hit=False)
                for step_name in step_names:
                    for bad_outcome in ("failure", "skipped"):
                        summary = _produce_summary(self.doc, job, repo, meta, {**steps, step_name: bad_outcome}, extra)["summary"]
                        proc = _run_bash(self.validator_script, cwd=repo, env={**base_env, f"SUMMARY_{job}": summary})
                        self.assertEqual(proc.returncode, 1, f"{job}:{step_name}={bad_outcome}")
                        self.assertIn(step_name, proc.stderr)

    def test_validator_rejects_dual_missing_rust_or_uncached_audit_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, _ = self._make_meta_and_repo(td, go_only=False)
            for rust_step in ("rust_fmt", "rust_tests", "rust_clippy", "rust_parity"):
                proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, step_overrides={"test": {rust_step: "skipped"}}))
                self.assertEqual(proc.returncode, 1)
                self.assertIn(rust_step, proc.stderr)
            proc = _run_bash(self.validator_script, cwd=repo, env=_build_validator_env(self.doc, repo, meta, go_only=False, cargo_hit=False, step_overrides={"security_ai": {"install_cargo_audit": "skipped"}}))
            self.assertEqual(proc.returncode, 1)
            self.assertIn("install_cargo_audit", proc.stderr)

    def test_mdbx_discovery_and_omission_blocking(self) -> None:
        list_script = _step_by_id(self.doc, "go_race_node", "mdbx_list")["run"]
        pkg_footer = "ok  \tgithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx\t0.01s\n"
        with tempfile.TemporaryDirectory() as td:
            repo, meta, _, _ = self._make_meta_and_repo(td, go_only=True)
            argv_log = Path(td) / "argv.log"
            _write_exec(repo / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{argv_log}"\nprintf "%s" "${{STUB_OUT:-}}"\nexit "${{STUB_RC:-0}}"\n')
            out_ok, kv_v1 = Path(td) / "list_ok.out", {}
            ten_tests = MDBX_REQUIRED + ("TestTreeRootReadExtra",)
            self.assertEqual(_run_bash(list_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out_ok), "STUB_OUT": "\n".join(ten_tests) + "\n" + pkg_footer}).returncode, 0)
            self.assertEqual((_parse_kv_output(out_ok)["has_all_required"], "--go -- go -C clients/go test -count=1 -race -run ^$ -list ^TestTreeRootRead ./internal/mdbx" in argv_log.read_text(encoding="utf-8")), ("true", True))
            for idx, omitted in enumerate(MDBX_REQUIRED):
                out_m = Path(td) / f"miss_{idx}.out"
                subset = tuple(n for n in MDBX_REQUIRED if n != omitted) + ("TestTreeRootReadExtra",)
                self.assertEqual(_run_bash(list_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(out_m), "STUB_OUT": "\n".join(subset) + "\n" + pkg_footer}).returncode, 0)
                kv_m = _parse_kv_output(out_m)
                self.assertEqual((kv_m["has_all_required"], kv_m["missing_tests"]), ("false", omitted))
                if omitted == "TestTreeRootReadV1":
                    kv_v1 = kv_m
            env_omitted = _build_validator_env(
                self.doc, repo, meta, go_only=True, step_overrides={"go_race_node": {"mdbx_race": "skipped"}},
                extra_overrides={"go_race_node": {"mdbx_has_all_required": kv_v1["has_all_required"], "mdbx_missing_tests": kv_v1["missing_tests"], "mdbx_discovered_tests": kv_v1["discovered_tests"]}},
            )
            val_proc = _run_bash(self.validator_script, cwd=repo, env=env_omitted)
            self.assertEqual((val_proc.returncode, "mdbx_race" in val_proc.stderr, "TestTreeRootReadV1" in val_proc.stderr), (1, True, True))
            for bad_out, bad_rc in (("", "0"), (pkg_footer, "0"), ("TestTreeRootReadV1\n", "0"), ("garbage\n" + pkg_footer, "0"), ("", "1")):
                self.assertNotEqual(_run_bash(list_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(Path(td) / "bad.out"), "STUB_OUT": bad_out, "STUB_RC": bad_rc}).returncode, 0)

    def test_ndjson_verifiers_enforce_named_passes(self) -> None:
        race_script, node_script, fixture_script = (_step_by_id(self.doc, "go_race_node", "mdbx_race")["run"], _step_by_id(self.doc, "go_race_node", "node_race")["run"], _step_by_id(self.doc, "test", "go_mdbx_fixture")["run"])
        ten_tests = MDBX_REQUIRED + ("TestTreeRootReadExtra",)
        with tempfile.TemporaryDirectory() as td:
            ws, argv_log = Path(td) / "ws", Path(td) / "argv.log"
            _write_exec(ws / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{argv_log}"\nprintf "%s" "${{STUB_OUT:-}}"\nexit "${{STUB_RC:-0}}"\n')
            env_race = {**os.environ, "GO_ONLY": "true", "DISCOVERED_TESTS": ",".join(ten_tests)}
            for script, base_e, full_set, omit_set, needle in (
                (race_script, env_race, ten_tests, ten_tests, "--go -- go -C clients/go test -json -race ./internal/mdbx -run ^TestTreeRootRead -count=1"),
                (fixture_script, os.environ.copy(), MDBX_TAGGED, MDBX_TAGGED, "--go -- go -C clients/go test -tags=rubin_mdbx_fixture -count=1 -json ./internal/mdbx -run ^TestTreeRootRead"),
                (node_script, {**os.environ, "GO_ONLY": "true"}, NODE_RACE_REQUIRED, NODE_RACE_REQUIRED, "--go -- go -C clients/go test -json -race ./node -run"),
            ):
                self.assertEqual(_run_bash(script, cwd=ws, env={**base_e, "STUB_OUT": _ndjson_passes(full_set)}).returncode, 0)
                self.assertEqual(_run_bash(script, cwd=ws, env={**base_e, "STUB_OUT": _ndjson_passes(full_set), "STUB_RC": "1"}).returncode, 1)
                self.assertIn(needle, argv_log.read_text(encoding="utf-8"))
                for omitted in omit_set:
                    proc = _run_bash(script, cwd=ws, env={**base_e, "STUB_OUT": _ndjson_passes(tuple(n for n in full_set if n != omitted))})
                    self.assertEqual((proc.returncode, omitted in proc.stderr), (1, True))
            skip_line = json.dumps({"Action": "skip", "Test": "TestTreeRootReadV1"}, separators=(",", ":"), allow_nan=False) + "\n"
            self.assertEqual(_run_bash(race_script, cwd=ws, env={**env_race, "STUB_OUT": _ndjson_passes(ten_tests[:-1]) + skip_line}).returncode, 1)

    def test_dispatch_steps_honor_go_only_and_dual_profiles(self) -> None:
        go_tests_script = _step_by_id(self.doc, "test", "go_tests")["run"]
        with tempfile.TemporaryDirectory() as td:
            ws, log, stub_bin = Path(td) / "ws", Path(td) / "calls.log", Path(td) / "bin"
            for sub in ("clients/go", "conformance"):
                (ws / sub).mkdir(parents=True)
            _write_exec(ws / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "DEV_ENV|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{RUBIN_P2P_INTEROP:-UNSET}}" "$*" >> "{log}"\nif [[ "$*" == *"TestCanonicalBlockRelayFixtureRows"* ]]; then printf "%s\\n" "${{RELAY_EVENT}}"; fi\nif [[ "$*" == *"TestSignDigest32ForConformanceFixture_Deterministic"* ]]; then printf \'{{"Action":"pass","Test":"TestSignDigest32ForConformanceFixture_Deterministic"}}\\n\'; fi\n')
            _write_exec(ws / "scripts" / "security" / "precheck.sh", f'#!/usr/bin/env bash\nprintf "PRECHECK|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "$*" >> "{log}"\n')
            _write_exec(ws / "scripts" / "node-runtime-total-parity-gate.sh", f'#!/usr/bin/env bash\nprintf "NODE_PARITY|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" >> "{log}"\n')
            _write_exec(stub_bin / "go", f'#!/usr/bin/env bash\nprintf "GO|%s|%s\\n" "$(basename "$PWD")" "$*" >> "{log}"\nif [[ "$*" == *"TestCanonicalBlockRelayFixtureRows"* ]]; then printf "%s\\n" "${{RELAY_EVENT}}"; fi\n')
            _write_exec(stub_bin / "cat", '#!/usr/bin/env bash\nif [[ "${1:-}" == "/tmp/node-runtime-total-parity-report.json" ]]; then printf "{}\\n"; exit 0; fi\nPATH="${PATH#*:}" exec cat "$@"\n')
            base_env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}", "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1"}
            base_env.pop("RUBIN_SPEC_ROOT", None)
            dispatch_matrix = (
                ("security_ai", "precheck", "true", "DEV_ENV|UNSET|UNSET|--go -- scripts/security/precheck.sh --ci"),
                ("security_ai", "precheck", "false", "PRECHECK|UNSET|--ci"),
                ("test", "fips_preflight", "true", "DEV_ENV|UNSET|UNSET|--go -- scripts/crypto/openssl/fips-preflight.sh"),
                ("test", "fips_preflight", "false", "DEV_ENV|UNSET|UNSET|-- scripts/crypto/openssl/fips-preflight.sh"),
                ("test", "mldsa_smoke", "true", "DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -json -run ^TestSignDigest32ForConformanceFixture_Deterministic$ ./consensus -count=1"),
                ("test", "mldsa_smoke", "false", "DEV_ENV|UNSET|UNSET|-- bash -lc cd clients/go && go test -json -run '^TestSignDigest32ForConformanceFixture_Deterministic$' ./consensus -count=1"),
                ("test", "conformance_go_tests", "true", "DEV_ENV|UNSET|UNSET|--go -- go -C conformance test -count=1 ./..."),
                ("test", "conformance_go_tests", "false", "GO|conformance|test ./..."),
                ("test", "go_cv_full", "true", "DEV_ENV|UNSET|UNSET|--go -- python3 conformance/runner/run_cv_bundle.py --go-only"),
                ("test", "go_cv_pv", "true", "DEV_ENV|UNSET|UNSET|--go -- python3 conformance/runner/run_cv_bundle.py --go-only --only-gates CV-PV-CACHE CV-PV-CURSOR CV-PV-DA CV-PV-DAG CV-PV-ERR CV-PV-MIXED CV-PV-STRESS"),
                ("test", "go_fuzz_inventory", "true", "DEV_ENV|UNSET|UNSET|--go -- scripts/ci/run_fuzz_stage2.sh --check-inventory"),
                ("conformance_fixtures_drift", "drift", "true", "DEV_ENV|UNSET|UNSET|--go -- python3 tools/check_conformance_fixtures_drift.py"),
                ("conformance_fixtures_drift", "drift", "false", "DEV_ENV|UNSET|UNSET|-- python3 tools/check_conformance_fixtures_drift.py"),
                ("test", "node_parity", "true", "DEV_ENV|UNSET|UNSET|--go -- bash scripts/node-runtime-total-parity-gate.sh"),
                ("test", "node_parity", "false", "NODE_PARITY|UNSET"),
            )
            for job, sid, go_flag, expected in dispatch_matrix:
                proc = _run_bash(_step_by_id(self.doc, job, sid)["run"], cwd=ws, env={**base_env, "GO_ONLY": go_flag})
                self.assertEqual((proc.returncode, expected in log.read_text(encoding="utf-8").splitlines()), (0, True), proc.stderr)
            pass_ev = json.dumps({"Action": "pass", "Test": "TestCanonicalBlockRelayFixtureRows"}, separators=(",", ":"), allow_nan=False)
            skip_ev = json.dumps({"Action": "skip", "Test": "TestCanonicalBlockRelayFixtureRows"}, separators=(",", ":"), allow_nan=False)
            self.assertEqual(_run_bash(go_tests_script, cwd=ws, env={**base_env, "GO_ONLY": "true", "RUBIN_SPEC_ROOT": str(ws), "RELAY_EVENT": pass_ev}).returncode, 0)
            self.assertEqual(_run_bash(go_tests_script, cwd=ws, env={**base_env, "GO_ONLY": "true", "RELAY_EVENT": skip_ev}).returncode, 0)
            self.assertNotEqual(_run_bash(go_tests_script, cwd=ws, env={**base_env, "GO_ONLY": "true", "RUBIN_SPEC_ROOT": str(ws), "RELAY_EVENT": skip_ev}).returncode, 0)
            self.assertEqual(_run_bash(go_tests_script, cwd=ws, env={**base_env, "GO_ONLY": "false", "RELAY_EVENT": skip_ev}).returncode, 0)
            lines = log.read_text(encoding="utf-8").splitlines()
            self.assertIn("DEV_ENV|UNSET|UNSET|--go -- go -C clients/go test -count=1 -skip ^(TestRubinConsensusCLI_RustParity_SeedRequests|FuzzRubinConsensusCLI_RustParity_(MerkleRoots|ParseTx|Sighash))$ ./...", lines)
            self.assertIn("GO|go|test ./...", lines)
            iso_repo, iso_log = Path(td) / "iso_repo", Path(td) / "iso.log"
            iso_repo.mkdir()
            _git(iso_repo, "init", "-q")
            iso_base = _commit_files(iso_repo, {"clients/go/consensus/verify_sig_openssl.go": "package consensus\n", "clients/go/node/a.go": "package node\n", "tools/check_consensus_openssl_isolation.py": "import os, pathlib, sys; pathlib.Path(os.environ['ISO_LOG']).open('a').write(' '.join(sys.argv[1:]) + '\\n')\n"}, "base")
            _git(iso_repo, "update-ref", "refs/remotes/origin/main", iso_base)
            iso_verify = _commit_files(iso_repo, {"clients/go/consensus/verify_sig_openssl.go": "package consensus\n// edit\n"}, "verify")
            _git(iso_repo, "checkout", "-q", iso_base)
            iso_other = _commit_files(iso_repo, {"clients/go/node/a.go": "package node\n// edit\n"}, "other")
            iso_script = _step_by_id(self.doc, "policy", "consensus_openssl")["run"]
            _git(iso_repo, "checkout", "--detach", "-q", iso_verify)
            self.assertEqual((_run_bash(iso_script, cwd=iso_repo, env={**os.environ, "ISO_LOG": str(iso_log), "GO_ONLY": "true", "GO_ROUTE_BASE_SHA": iso_base, "EVENT_NAME": "pull_request", "BASE_REF": "main", "EVENT_BEFORE": ""}).returncode, _run_bash(iso_script, cwd=iso_repo, env={**os.environ, "ISO_LOG": str(iso_log), "GO_ONLY": "false", "GO_ROUTE_BASE_SHA": "", "EVENT_NAME": "pull_request", "BASE_REF": "main", "EVENT_BEFORE": ""}).returncode), (0, 0))
            self.assertEqual(iso_log.read_text(encoding="utf-8").splitlines(), ["clients/go/consensus/verify_sig_openssl.go clients/rust/crates/rubin-consensus/src/verify_sig_openssl.rs"] * 2)
            _git(iso_repo, "checkout", "--detach", "-q", iso_other)
            skip_proc = _run_bash(iso_script, cwd=iso_repo, env={**os.environ, "ISO_LOG": str(iso_log), "GO_ONLY": "true", "GO_ROUTE_BASE_SHA": iso_base, "EVENT_NAME": "pull_request", "BASE_REF": "main", "EVENT_BEFORE": ""})
            self.assertEqual((skip_proc.returncode, "SKIP:" in skip_proc.stdout, len(iso_log.read_text(encoding="utf-8").splitlines())), (0, True, 2))

    def test_policy_go_route_script_classification_and_fail_closed(self) -> None:
        go_route_script = _step_by_id(self.doc, "policy", "go_route")["run"]
        self.assertIn(LEGACY_SELECTOR_BLOB, go_route_script)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            base_sha = _commit_files(repo, {"tools/ci_test_relevance.py": SELECTOR_PATH.read_text(encoding="utf-8"), "clients/go/go.mod": "module example.com/go\n", "clients/go/node/a.go": "package node\n", "clients/rust/lib.rs": "pub fn x() {}\n"}, "base")
            head_go = _commit_files(repo, {"clients/go/node/a.go": "package node\n// go edit\n"}, "go")
            _git(repo, "checkout", "-q", base_sha)
            head_mix = _commit_files(repo, {"clients/go/node/a.go": "package node\n// mix\n", "clients/rust/lib.rs": "pub fn y() {}\n"}, "mix")
            merge_sha = _commit_files(repo, {"README.md": "integration\n"}, "merge")
            common = {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": merge_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol"}

            out_go, out_mix, out_fork = Path(td) / "go.out", Path(td) / "mix.out", Path(td) / "fork.out"
            self.assertEqual(_run_bash(go_route_script, cwd=repo, env={**common, "PR_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(out_go)}).returncode, 0)
            kv_go = _parse_kv_output(out_go)
            self.assertEqual((kv_go["go_only"], kv_go["head_sha"], kv_go["event_sha"], _git(repo, "rev-parse", "HEAD")), ("true", head_go, merge_sha, head_go))

            _git(repo, "checkout", "--detach", "-q", merge_sha)
            self.assertEqual(_run_bash(go_route_script, cwd=repo, env={**common, "PR_HEAD_SHA": head_mix, "GITHUB_OUTPUT": str(out_mix)}).returncode, 0)
            self.assertEqual((_parse_kv_output(out_mix)["go_only"], _git(repo, "rev-parse", "HEAD")), ("false", merge_sha))
            self.assertEqual(_run_bash(go_route_script, cwd=repo, env={**common, "PR_HEAD_SHA": head_go, "PR_HEAD_REPO": "fork/rubin-protocol", "GITHUB_OUTPUT": str(out_fork)}).returncode, 0)
            self.assertEqual(_parse_kv_output(out_fork)["go_only"], "false")
            self.assertNotEqual(_run_bash(go_route_script, cwd=repo, env={**common, "PR_BASE_SHA": merge_sha, "PR_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(Path(td) / "bad.out")}).returncode, 0)

            _git(repo, "checkout", "--detach", "-q", base_sha)
            broken_base = _commit_files(repo, {"tools/ci_test_relevance.py": "raise SystemExit(1)\n"}, "broken")
            broken_head = _commit_files(repo, {"clients/go/node/a.go": "package node\n// broken\n"}, "broken head")
            self.assertNotEqual(_run_bash(go_route_script, cwd=repo, env={**common, "PR_BASE_SHA": broken_base, "PR_HEAD_SHA": broken_head, "GITHUB_OUTPUT": str(Path(td) / "broken.out")}).returncode, 0)

    def test_policy_go_route_recognizes_legacy_selector_blob(self) -> None:
        if subprocess.run(["git", "cat-file", "-e", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, check=False).returncode != 0:
            self.skipTest("legacy selector blob absent from shallow clone")
        legacy_bytes = subprocess.run(["git", "cat-file", "blob", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, stdout=subprocess.PIPE, check=True).stdout
        go_route_script = _step_by_id(self.doc, "policy", "go_route")["run"]
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            sel = repo / "tools" / "ci_test_relevance.py"
            sel.parent.mkdir(parents=True, exist_ok=True)
            sel.write_bytes(legacy_bytes)
            _git(repo, "add", "tools/ci_test_relevance.py")
            base_sha = _commit_files(repo, {"clients/go/go.mod": "module example.com/go\n", "clients/go/node/a.go": "package node\n"}, "legacy")
            self.assertEqual(_git(repo, "rev-parse", f"{base_sha}:tools/ci_test_relevance.py"), LEGACY_SELECTOR_BLOB)
            head_sha = _commit_files(repo, {"clients/go/node/a.go": "package node\n// edit\n"}, "go edit")
            out_legacy = Path(td) / "legacy.out"
            env = {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": head_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_SHA": head_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol", "GITHUB_OUTPUT": str(out_legacy)}
            proc = _run_bash(go_route_script, cwd=repo, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(_parse_kv_output(out_legacy)["go_only"], "false")


def _setup_cov_ws(td: str) -> tuple[Path, Path, Path, Path]:
    ws, stub_bin, log = Path(td) / "ws", Path(td) / "bin", Path(td) / "calls.log"
    (ws / "clients" / "go").mkdir(parents=True)
    (ws / "clients" / "rust").mkdir(parents=True)
    sentinel = ws / "clients" / "rust" / "lcov.info"
    sentinel.write_text("SF:sentinel.rs\nend_of_record\n", encoding="utf-8")
    _write_exec(stub_bin / "go", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "GO|%s\\n" "$*" >> "$STUB_LOG"\nif [[ "${1:-}" == "list" ]]; then [[ "${STUB_GO_LIST_RC:-0}" == "0" ]] || exit "${STUB_GO_LIST_RC}"; if [[ -n "${STUB_GO_LIST_OUT+x}" ]]; then printf "%s\\n" "$STUB_GO_LIST_OUT"; else printf "%s\\n" github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/cmd/extra; fi; exit 0; fi\nprof=""\nfor arg in "$@"; do case "$arg" in -coverprofile=*) prof="${arg#-coverprofile=}" ;; esac; done\nif [[ -n "$prof" && -n "${STUB_GO_PROFILE+x}" ]]; then printf "%s" "$STUB_GO_PROFILE" > "$prof"; fi\n[[ "${STUB_GO_TEST_RC:-0}" == "0" ]] || exit "${STUB_GO_TEST_RC}"\nif [[ -n "$prof" && -z "${STUB_GO_PROFILE+x}" ]]; then printf "mode: set\\ngithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/mdbx_fixture_cgo.go:10.1,12.2 1 1\\ngithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/reader.go:20.1,25.2 2 1\\n" > "$prof"; fi\n')
    _write_exec(stub_bin / "cargo", '#!/usr/bin/env bash\nset -euo pipefail\nprintf "CARGO|%s\\n" "$*" >> "$STUB_LOG"\nout_dir=""\nwhile [[ $# -gt 0 ]]; do if [[ "$1" == "--output-dir" ]]; then out_dir="$2"; shift 2; else shift; fi; done\nprintf "SF:clients/rust/lib.rs\\nDA:1,1\\nend_of_record\\n" > "${out_dir}/lcov.info"\n')
    return ws, stub_bin, log, sentinel


def _run_cov_script(ws: Path, stub_bin: Path, log: Path, extra_env: dict[str, str], args: tuple[str, ...] | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}", "STUB_LOG": str(log)}
    for key in ("RUBIN_GO_ONLY", "GO_COVER_OUT", "RUST_LCOV_OUT"):
        env.pop(key, None)
    env.update(extra_env)
    return subprocess.run(["bash", str(COVERAGE_SCRIPT), *(args if args is not None else (str(ws),))], cwd=ws, env=env, capture_output=True, text=True, check=False)


class GoCiCoverageCutoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cov_doc = yaml.safe_load(COVERAGE_WORKFLOW.read_text(encoding="utf-8"))

    def test_coverage_script_go_only_filters_and_keeps_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, sentinel = _setup_cov_ws(td)
            go_out = Path(td) / "private" / "go-only.out"
            proc = _run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)})
            self.assertEqual((proc.returncode, f"go coverage: {go_out}" in proc.stdout, "rust lcov:" in proc.stdout), (0, True, False), proc.stderr)
            text, calls = go_out.read_text(encoding="utf-8"), log.read_text(encoding="utf-8")
            self.assertEqual((text.startswith("mode: set\n"), "internal/mdbx/reader.go:20.1,25.2 2 1" in text, "mdbx_fixture_cgo.go:" in text), (True, True, False))
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "SF:sentinel.rs\nend_of_record\n")
            self.assertEqual(("CARGO|" in calls, "./cmd/rubin-node" in calls, "./cmd/rubin-txgen" in calls, "cmd/extra" in calls), (False, True, True, False))
            shutil.rmtree(ws / "clients" / "rust")
            self.assertEqual(_run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1"}).returncode, 0)
            self.assertEqual(((ws / "clients" / "go" / "coverage.out").is_file(), (ws / "clients" / "rust").exists()), (True, False))

    def test_coverage_script_failure_and_bad_args_preserve_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, sentinel = _setup_cov_ws(td)
            go_out = Path(td) / "go.out"
            go_out.write_text("mode: set\nstale:1.1,1.2 1 1\n", encoding="utf-8")
            self.assertNotEqual(_run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out), "STUB_GO_LIST_RC": "1"}).returncode, 0)
            self.assertEqual((go_out.exists(), "GO|test" in log.read_text(encoding="utf-8")), (False, False))
            log.write_text("", encoding="utf-8")
            self.assertNotEqual(_run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out), "STUB_GO_LIST_OUT": "github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/cmd/only"}).returncode, 0)
            self.assertNotIn("GO|test", log.read_text(encoding="utf-8"))
            go_out.write_text("stale\n", encoding="utf-8")
            self.assertNotEqual(_run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out), "STUB_GO_TEST_RC": "1", "STUB_GO_PROFILE": "mode: set\npartial:1.1,1.2 1 1\n"}).returncode, 0)
            self.assertFalse(go_out.exists())
            fixture_only = "mode: set\ngithub.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx/mdbx_fixture_cgo.go:10.1,12.2 1 1\n"
            self.assertNotEqual(_run_cov_script(ws, stub_bin, log, {"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out), "STUB_GO_PROFILE": fixture_only}).returncode, 0)
            self.assertFalse(go_out.exists())
            go_out.write_text("keep\n", encoding="utf-8")
            link_out, alias_rust, go_link = Path(td) / "link.out", Path(td) / "alias_rust", ws / "clients" / "go" / "link.out"
            link_out.symlink_to(go_out)
            go_link.symlink_to(go_out)
            alias_rust.symlink_to(ws / "clients" / "rust")
            for extra_env, args in (({"RUBIN_GO_ONLY": "2", "GO_COVER_OUT": str(go_out)}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(go_out)}, (str(ws), "extra")), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(link_out)}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(sentinel)}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(alias_rust / "lcov.info")}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(ws / "clients" / "rust" / "newdir" / ".." / "lcov.info")}, None), ({"RUBIN_GO_ONLY": "1", "GO_COVER_OUT": str(ws / "clients" / "go" / "newdir" / ".." / "link.out")}, None)):
                log.write_text("", encoding="utf-8")
                self.assertEqual(_run_cov_script(ws, stub_bin, log, extra_env, args).returncode, 2)
                self.assertEqual((go_out.read_text(encoding="utf-8"), sentinel.read_text(encoding="utf-8"), go_link.is_symlink(), (ws / "clients" / "rust" / "newdir").exists(), (ws / "clients" / "go" / "newdir").exists(), log.read_text(encoding="utf-8")), ("keep\n", "SF:sentinel.rs\nend_of_record\n", True, False, False, ""))

    def test_coverage_script_dual_runs_both_and_rejects_alias(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws, stub_bin, log, _ = _setup_cov_ws(td)
            go_out, rust_out = Path(td) / "out" / "go.out", Path(td) / "out" / "rust.info"
            proc = _run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(go_out), "RUST_LCOV_OUT": str(rust_out)})
            calls = log.read_text(encoding="utf-8")
            self.assertEqual((proc.returncode, f"go coverage: {go_out}" in proc.stdout, f"rust lcov: {rust_out}" in proc.stdout), (0, True, True), proc.stderr)
            self.assertEqual(("internal/mdbx/reader.go:20.1,25.2 2 1" in go_out.read_text(encoding="utf-8"), "SF:clients/rust/lib.rs" in rust_out.read_text(encoding="utf-8"), "GO|test" in calls, "CARGO|tarpaulin" in calls), (True, True, True, True))
            self.assertEqual(_run_cov_script(ws, stub_bin, log, {"GO_COVER_OUT": str(rust_out), "RUST_LCOV_OUT": str(rust_out)}).returncode, 2)

    def test_coverage_workflow_step_wiring_and_dual_guards(self) -> None:
        steps = self.cov_doc["jobs"]["coverage"]["steps"]
        rust_names = {"Resolve Rust cache identity", "Cache Cargo registry", "Cache Rust coverage target", "Cache cargo-tarpaulin", "Install cargo-tarpaulin"}
        rust_ifs = [s.get("if") for s in steps if (s.get("name") in rust_names) or str(s.get("uses", "")).startswith("dtolnay/rust-toolchain@")]
        self.assertEqual(rust_ifs, ["steps.go_route.outputs.go_only != 'true'"] * 6)
        gen_go, upload_go, report_go, final_go = (_step_by_id(self.cov_doc, "coverage", sid) for sid in ("gen_go", "upload_go", "report_go", "final_go"))
        codacy_base = {"CODACY_API_TOKEN": "${{ secrets.CODACY_API_TOKEN }}", "CODACY_ORGANIZATION_PROVIDER": "gh", "CODACY_USERNAME": "${{ github.repository_owner }}", "CODACY_PROJECT_NAME": "rubin-protocol", "CODACY_COMMIT_UUID": "${{ steps.go_route.outputs.head_sha }}"}
        self.assertEqual((gen_go.get("if"), gen_go["env"], upload_go.get("if"), upload_go["with"]), ("steps.go_route.outputs.go_only == 'true'", {"EXPECTED_HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success'", {"name": "codacy-coverage-${{ steps.go_route.outputs.head_sha }}-${{ github.run_id }}-${{ github.run_attempt }}", "path": "clients/go/coverage.out", "if-no-files-found": "error", "retention-days": 7}))
        self.assertEqual((report_go.get("if"), report_go["env"], final_go.get("if"), final_go["env"]), ("steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success' && steps.upload_go.outcome == 'success'", {**codacy_base, "EXPECTED_GO_SHA256": "${{ steps.gen_go.outputs.go_sha256 }}"}, "steps.go_route.outputs.go_only == 'true' && steps.gen_go.outcome == 'success' && steps.upload_go.outcome == 'success' && steps.report_go.outcome == 'success'", codacy_base))
        self.assertEqual([_step_by_name(self.cov_doc, "coverage", n).get("if") for n in ("Generate coverage artifacts", "Upload coverage artifacts", "Upload to Codacy")], ["steps.go_route.outputs.go_only != 'true'"] * 3)
        dual_path = _step_by_name(self.cov_doc, "coverage", "Upload coverage artifacts")["with"]["path"]
        self.assertEqual(("clients/go/coverage.out" in dual_path, "clients/rust/lcov.info" in dual_path), (True, True))

    def test_coverage_workflow_route_and_gen_go_step(self) -> None:
        route_script, gen_script = _step_by_id(self.cov_doc, "coverage", "go_route")["run"], _step_by_id(self.cov_doc, "coverage", "gen_go")["run"]
        self.assertIn(LEGACY_SELECTOR_BLOB, route_script)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            base_sha = _commit_files(repo, {"tools/ci_test_relevance.py": SELECTOR_PATH.read_text(encoding="utf-8"), "clients/go/go.mod": "module example.com/go\n", "clients/go/a.go": "package a\n", "clients/rust/lib.rs": "pub fn x() {}\n"}, "base")
            head_go = _commit_files(repo, {"clients/go/a.go": "package a\n// go\n"}, "go")
            _git(repo, "checkout", "-q", base_sha)
            head_mix = _commit_files(repo, {"clients/go/a.go": "package a\n// mix\n", "clients/rust/lib.rs": "pub fn y() {}\n"}, "mix")
            _git(repo, "checkout", "--detach", "-q", head_go)
            common = {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": head_go, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol"}
            out_go, out_mix = Path(td) / "go.out", Path(td) / "mix.out"
            self.assertEqual(_run_bash(route_script, cwd=repo, env={**common, "PR_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(out_go)}).returncode, 0)
            self.assertEqual((_parse_kv_output(out_go)["go_only"], _parse_kv_output(out_go)["head_sha"]), ("true", head_go))
            self.assertEqual(_run_bash(route_script, cwd=repo, env={**common, "PR_HEAD_SHA": head_mix, "GITHUB_OUTPUT": str(out_mix)}).returncode, 0)
            self.assertEqual(_parse_kv_output(out_mix)["go_only"], "false")
            _git(repo, "checkout", "--detach", "-q", head_mix)
            self.assertNotEqual(_run_bash(route_script, cwd=repo, env={**common, "PR_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(Path(td) / "drift.out")}).returncode, 0)
            _git(repo, "checkout", "--detach", "-q", head_go)
            _write_exec(repo / "scripts" / "run-codacy-coverage.sh", "#!/usr/bin/env bash\nexit 0\n")
            _write_exec(repo / "scripts" / "dev-env.sh", '#!/usr/bin/env bash\nset -euo pipefail\nif [[ -n "${STUB_COV+x}" ]]; then printf "%s" "$STUB_COV" > clients/go/coverage.out; else rm -f clients/go/coverage.out; fi\n')
            valid_cov, gen_out, bad_out = "mode: set\nexample.com/a.go:1.1,2.2 1 1\n", Path(td) / "gen.out", Path(td) / "bad_gen.out"
            self.assertEqual(_run_bash(gen_script, cwd=repo, env={**os.environ, "EXPECTED_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(gen_out), "STUB_COV": valid_cov}).returncode, 0)
            self.assertEqual(_parse_kv_output(gen_out)["go_sha256"], hashlib.sha256(valid_cov.encode("utf-8")).hexdigest())
            for bad_env in ({"EXPECTED_HEAD_SHA": head_go}, {"EXPECTED_HEAD_SHA": head_go, "STUB_COV": ""}, {"EXPECTED_HEAD_SHA": head_go, "STUB_COV": "mode: set\n"}, {"EXPECTED_HEAD_SHA": head_mix, "STUB_COV": valid_cov}):
                bad_out.write_text("", encoding="utf-8")
                self.assertNotEqual(_run_bash(gen_script, cwd=repo, env={**os.environ, "GITHUB_OUTPUT": str(bad_out), **bad_env}).returncode, 0)
                self.assertEqual(bad_out.read_text(encoding="utf-8"), "")

    def test_coverage_workflow_route_legacy_selector_blob(self) -> None:
        if subprocess.run(["git", "cat-file", "-e", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, check=False).returncode != 0:
            self.skipTest("legacy selector blob absent from shallow clone")
        legacy_bytes = subprocess.run(["git", "cat-file", "blob", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, stdout=subprocess.PIPE, check=True).stdout
        route_script = _step_by_id(self.cov_doc, "coverage", "go_route")["run"]
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / "tools").mkdir(parents=True)
            _git(repo, "init", "-q")
            (repo / "tools" / "ci_test_relevance.py").write_bytes(legacy_bytes)
            _git(repo, "add", "tools/ci_test_relevance.py")
            base_sha = _commit_files(repo, {"clients/go/go.mod": "module example.com/go\n", "clients/go/a.go": "package a\n"}, "legacy")
            head_sha = _commit_files(repo, {"clients/go/a.go": "package a\n// go\n"}, "go")
            out_legacy = Path(td) / "legacy.out"
            env = {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": head_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_SHA": head_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol", "GITHUB_OUTPUT": str(out_legacy)}
            self.assertEqual((_run_bash(route_script, cwd=repo, env=env).returncode, _parse_kv_output(out_legacy)["go_only"]), (0, "false"))

    def test_coverage_workflow_report_final_and_dual_dispatch(self) -> None:
        report_script, final_script, dual_script = _step_by_id(self.cov_doc, "coverage", "report_go")["run"], _step_by_id(self.cov_doc, "coverage", "final_go")["run"], _step_by_name(self.cov_doc, "coverage", "Upload to Codacy")["run"]
        head_sha, valid_cov = "a" * 40, "mode: set\nexample.com/a.go:1.1,2.2 1 1\n"
        with tempfile.TemporaryDirectory() as td:
            ws, log = Path(td) / "ws", Path(td) / "rep.log"
            (ws / "clients" / "go").mkdir(parents=True)
            (ws / "clients" / "rust").mkdir(parents=True)
            (ws / "clients" / "go" / "coverage.out").write_text(valid_cov, encoding="utf-8")
            (ws / "clients" / "rust" / "lcov.info").write_text("SF:lib.rs\nDA:1,1\nend_of_record\n", encoding="utf-8")
            _write_exec(ws / "scripts" / "codacy-coverage-reporter.sh", '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$STUB_LOG"\nexit "${STUB_RC:-0}"\n')
            base_env = {**os.environ, "STUB_LOG": str(log), "CODACY_API_TOKEN": "tok", "CODACY_ORGANIZATION_PROVIDER": "gh", "CODACY_USERNAME": "2tbmz9y2xt-lang", "CODACY_PROJECT_NAME": "rubin-protocol", "CODACY_COMMIT_UUID": head_sha, "EXPECTED_GO_SHA256": hashlib.sha256(valid_cov.encode("utf-8")).hexdigest()}
            self.assertEqual(_run_bash(report_script, cwd=ws, env=base_env).returncode, 0)
            rep_lines = log.read_text(encoding="utf-8").splitlines()
            self.assertEqual((len(rep_lines), "--force-coverage-parser go --partial" in rep_lines[0], "lcov" in rep_lines[0]), (1, True, False))
            for bad in ({"CODACY_API_TOKEN": ""}, {"EXPECTED_GO_SHA256": "0" * 64}, {"STUB_RC": "1"}):
                self.assertNotEqual(_run_bash(report_script, cwd=ws, env={**base_env, **bad}).returncode, 0)
            log.write_text("", encoding="utf-8")
            self.assertEqual(_run_bash(final_script, cwd=ws, env=base_env).returncode, 0)
            self.assertIn(f"final -a tok --organization-provider gh -u 2tbmz9y2xt-lang -p rubin-protocol --commit-uuid {head_sha}", log.read_text(encoding="utf-8"))
            for bad in ({"CODACY_API_TOKEN": ""}, {"STUB_RC": "1"}):
                self.assertNotEqual(_run_bash(final_script, cwd=ws, env={**base_env, **bad}).returncode, 0)
            log.write_text("", encoding="utf-8")
            self.assertEqual(_run_bash(dual_script, cwd=ws, env=base_env).returncode, 0)
            dual_log = log.read_text(encoding="utf-8")
            self.assertEqual(("--force-coverage-parser go" in dual_log, "--force-coverage-parser lcov" in dual_log, "final " in dual_log), (True, True, True))
            dual_gen_s = _step_by_name(self.cov_doc, "coverage", "Generate coverage artifacts")["run"]
            _write_exec(ws / "scripts" / "run-codacy-coverage.sh", '#!/usr/bin/env bash\nprintf "COV_DUAL|%s|%s\\n" "${RUBIN_GO_ONLY:-UNSET}" "${RUBIN_P2P_INTEROP:-UNSET}" >> "$STUB_LOG"\n')
            log.write_text("", encoding="utf-8")
            self.assertEqual((_run_bash(dual_gen_s, cwd=ws, env={**base_env, "RUBIN_GO_ONLY": "1", "RUBIN_P2P_INTEROP": "1"}).returncode, log.read_text(encoding="utf-8").strip()), (0, "COV_DUAL|UNSET|UNSET"))


class GoCiRuntimePerfCutoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.perf_doc = yaml.safe_load(PERF_WORKFLOW.read_text(encoding="utf-8"))

    def test_perf_suite_go_only_and_failure_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, out_dir, stub_bin, log = Path(td) / "repo", Path(td) / "out", Path(td) / "bin", Path(td) / "calls.log"
            for sub in ("clients/go", "clients/rust"):
                (repo / sub).mkdir(parents=True)
            out_dir.mkdir()
            (out_dir / "rust_metrics.json").write_text('{"stale":true}\n', encoding="utf-8")
            crit_sentinel = Path(td) / "target" / "criterion" / "rubin_node_txpool" / "sentinel.txt"
            crit_sentinel.parent.mkdir(parents=True)
            crit_sentinel.write_text("keep\n", encoding="utf-8")
            _write_exec(stub_bin / "go", '#!/usr/bin/env bash\nprintf "GO|%s\\n" "$*" >> "$STUB_LOG"\nprintf "%s\\n" "${STUB_GO_OUT:-BenchmarkMempoolAddTx-8 1 100.0 ns/op 10 B/op 1 allocs/op}"\nexit "${STUB_GO_RC:-0}"\n')
            _write_exec(stub_bin / "cargo", '#!/usr/bin/env bash\nprintf "CARGO|%s\\n" "$*" >> "$STUB_LOG"\n')
            def run_suite(extra_env: dict[str, str], args: tuple[str, ...] | None = None) -> subprocess.CompletedProcess[str]:
                env = {**{k: v for k, v in os.environ.items() if k not in {"RUBIN_GO_ONLY", "RUBIN_P2P_INTEROP", "CARGO_TARGET_DIR"}}, "PATH": f"{stub_bin}:{os.environ['PATH']}", "STUB_LOG": str(log), **extra_env}
                return subprocess.run(["bash", str(PERF_SUITE), *(args if args is not None else ("--repo-root", str(repo), "--output-dir", str(out_dir)))], cwd=repo, env=env, capture_output=True, text=True, check=False)
            proc_ok = run_suite({"RUBIN_GO_ONLY": "1"})
            self.assertEqual((proc_ok.returncode, (out_dir / "go_metrics.json").is_file(), (out_dir / "rust_metrics.json").read_text(encoding="utf-8"), crit_sentinel.exists(), "CARGO|" in log.read_text(encoding="utf-8")), (0, True, '{"stale":true}\n', True, False), proc_ok.stderr)
            self.assertEqual(run_suite({"RUBIN_GO_ONLY": "1", "CARGO_TARGET_DIR": "relative/path"}).returncode, 0)
            for fail_env in ({"RUBIN_GO_ONLY": "1", "STUB_GO_OUT": "no benchmark rows"}, {"RUBIN_GO_ONLY": "1", "STUB_GO_RC": "1"}):
                (out_dir / "go_metrics.json").write_text('{"stale":true}\n', encoding="utf-8")
                self.assertEqual((run_suite(fail_env).returncode, (out_dir / "go_metrics.json").exists()), (1, False))
            out_bad = Path(td) / "uncreated"
            proc_bad, proc_dual = run_suite({"RUBIN_GO_ONLY": "2"}, ("--repo-root", str(repo), "--output-dir", str(out_bad))), run_suite({})
            self.assertEqual((proc_bad.returncode, out_bad.exists(), "RUBIN_GO_ONLY" in proc_bad.stderr, run_suite({"RUBIN_GO_ONLY": "1"}, ("--repo-root",)).returncode, proc_dual.returncode, "CARGO_TARGET_DIR must be an absolute path" in proc_dual.stderr), (2, False, True, 2, 2, True))

    def test_perf_workflow_route_wiring_and_dispatch(self) -> None:
        steps = self.perf_doc["jobs"]["runtime-perf"]["steps"]
        rust_names = {"Resolve Rust cache identity", "Cache Cargo registry", "Cache Rust runtime perf target"}
        self.assertEqual([s.get("if") for s in steps if (s.get("name") in rust_names) or str(s.get("uses", "")).startswith("dtolnay/rust-toolchain@")], ["steps.go_route.outputs.go_only != 'true'"] * 4)
        perf_envs = [
            {"GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "BASE_SHA": "${{ steps.go_route.outputs.base_sha }}", "HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}", "PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}"},
            {"CARGO_TARGET_DIR": "${{ runner.temp }}/runtime-perf-target", "GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "BASE_SHA": "${{ steps.go_route.outputs.base_sha }}"},
            {"CARGO_TARGET_DIR": "${{ runner.temp }}/runtime-perf-target", "GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"},
            {"GO_ONLY": "${{ steps.go_route.outputs.go_only }}"}, {"GO_ONLY": "${{ steps.go_route.outputs.go_only }}", "HEAD_SHA": "${{ steps.go_route.outputs.head_sha }}"},
        ]
        self.assertEqual([_step_by_id(self.perf_doc, "runtime-perf", sid)["env"] for sid in ("prepare_base", "run_base", "run_head", "compare_perf", "build_trend")], perf_envs)
        route_s, prep_s, base_s, head_s, cmp_s, trend_s = (_step_by_id(self.perf_doc, "runtime-perf", sid)["run"] for sid in ("go_route", "prepare_base", "run_base", "run_head", "compare_perf", "build_trend"))
        self.assertIn(LEGACY_SELECTOR_BLOB, route_s)
        with tempfile.TemporaryDirectory() as td:
            repo, log, stub_bin = Path(td) / "repo", Path(td) / "perf.log", Path(td) / "bin"
            repo.mkdir()
            _git(repo, "init", "-q")
            base_sha = _commit_files(repo, {"tools/ci_test_relevance.py": SELECTOR_PATH.read_text(encoding="utf-8"), "clients/go/go.mod": "module example.com/go\n", "clients/go/node/a.go": "package node\n", "clients/rust/lib.rs": "pub fn x() {}\n"}, "base")
            head_go = _commit_files(repo, {"clients/go/node/a.go": "package node\n// go\n"}, "go")
            _git(repo, "checkout", "-q", base_sha)
            head_mix = _commit_files(repo, {"clients/go/node/a.go": "package node\n// mix\n", "clients/rust/lib.rs": "pub fn y() {}\n"}, "mix")
            merge_sha = _commit_files(repo, {"README.md": "merge\n"}, "merge")
            common = {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": merge_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol"}
            out_go, out_mix = Path(td) / "go.out", Path(td) / "mix.out"
            self.assertEqual(_run_bash(route_s, cwd=repo, env={**common, "PR_HEAD_SHA": head_go, "GITHUB_OUTPUT": str(out_go)}).returncode, 0)
            kv_go = _parse_kv_output(out_go)
            prep_env = {**os.environ, "RUNNER_TEMP": td, "GO_ONLY": "true", "BASE_SHA": base_sha, "HEAD_SHA": head_go, "PR_BASE_SHA": base_sha}
            self.assertEqual((kv_go["go_only"], kv_go["base_sha"], kv_go["head_sha"], _git(repo, "rev-parse", "HEAD"), _run_bash(prep_s, cwd=repo, env=prep_env).returncode, _git(Path(td) / "runtime-perf-base", "rev-parse", "HEAD")), ("true", base_sha, head_go, head_go, 0, base_sha))
            for bad_prep in ({"BASE_SHA": head_go}, {"GO_ONLY": ""}):
                self.assertNotEqual(_run_bash(prep_s, cwd=repo, env={**prep_env, **bad_prep}).returncode, 0)
            _git(repo, "checkout", "--detach", "-q", merge_sha)
            self.assertEqual((_run_bash(route_s, cwd=repo, env={**common, "PR_HEAD_SHA": head_mix, "GITHUB_OUTPUT": str(out_mix)}).returncode, _parse_kv_output(out_mix)["go_only"], _git(repo, "rev-parse", "HEAD")), (0, "false", merge_sha))
            _git(repo, "checkout", "--detach", "-q", head_go)
            _write_exec(repo / "scripts" / "dev-env.sh", f'#!/usr/bin/env bash\nprintf "DEV_ENV|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{CARGO_TARGET_DIR:-UNSET}}" "$*" >> "{log}"\nif [[ "$*" == *"compare_runtime_perf.py"* ]]; then mkdir -p artifacts/runtime-perf; printf "ok\\n" > artifacts/runtime-perf/summary.md; fi\nexit "${{STUB_RC:-0}}"\n')
            _write_exec(repo / "scripts" / "runtime_perf" / "run_runtime_perf_suite.sh", f'#!/usr/bin/env bash\nprintf "DIRECT_SUITE|%s|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "${{CARGO_TARGET_DIR:-UNSET}}" "$*" >> "{log}"\nexit "${{STUB_RC:-0}}"\n')
            _write_exec(stub_bin / "python3", f'#!/usr/bin/env bash\nprintf "DIRECT_PY|%s|%s\\n" "${{RUBIN_GO_ONLY:-UNSET}}" "$*" >> "{log}"\nif [[ "$*" == *"compare_runtime_perf.py"* ]]; then mkdir -p artifacts/runtime-perf; printf "ok\\n" > artifacts/runtime-perf/summary.md; fi\n')
            denv = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}", "RUNNER_TEMP": td, "RUBIN_GO_ONLY": "1", "CARGO_TARGET_DIR": "/tmp/target", "GITHUB_STEP_SUMMARY": str(Path(td) / "summary.md"), "GITHUB_RUN_ID": "9", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_RUN_NUMBER": "3", "GITHUB_SHA": merge_sha, "GITHUB_REF": "refs/pull/1/merge", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_WORKFLOW": "runtime-perf-guardrails"}
            self.assertEqual((_run_bash(base_s, cwd=repo, env={**denv, "GO_ONLY": "true", "BASE_SHA": base_sha, "STUB_RC": "1"}).returncode, (repo / "artifacts/runtime-perf/base/exit_code.txt").read_text(encoding="utf-8").strip()), (0, "1"))
            self.assertNotEqual(_run_bash(base_s, cwd=repo, env={**denv, "GO_ONLY": "true", "BASE_SHA": head_go}).returncode, 0)
            self.assertEqual((_run_bash(head_s, cwd=repo, env={**denv, "GO_ONLY": "true", "HEAD_SHA": head_go, "STUB_RC": "1"}).returncode, (repo / "artifacts/runtime-perf/head/exit_code.txt").read_text(encoding="utf-8").strip()), (0, "1"))
            self.assertNotEqual(_run_bash(head_s, cwd=repo, env={**denv, "GO_ONLY": "true", "HEAD_SHA": base_sha}).returncode, 0)
            self.assertEqual((_run_bash(head_s, cwd=repo, env={**denv, "GO_ONLY": "false", "HEAD_SHA": head_go}).returncode, (repo / "artifacts/runtime-perf/head/exit_code.txt").read_text(encoding="utf-8").strip()), (0, "0"))
            dual_tmp = Path(td) / "dual_tmp"
            dual_tmp.mkdir()
            self.assertEqual((_run_bash(prep_s, cwd=repo, env={**prep_env, "RUNNER_TEMP": str(dual_tmp), "GO_ONLY": "false"}).returncode, _git(dual_tmp / "runtime-perf-base", "rev-parse", "HEAD")), (0, base_sha))
            self.assertEqual((_run_bash(base_s, cwd=repo, env={**denv, "RUNNER_TEMP": str(dual_tmp), "GO_ONLY": "false", "BASE_SHA": base_sha}).returncode, (repo / "artifacts/runtime-perf/base/exit_code.txt").read_text(encoding="utf-8").strip()), (0, "0"))
            for step_s in (cmp_s, trend_s):
                self.assertEqual((_run_bash(step_s, cwd=repo, env={**denv, "GO_ONLY": "true", "HEAD_SHA": head_go}).returncode, _run_bash(step_s, cwd=repo, env={**denv, "GO_ONLY": "false", "HEAD_SHA": head_go}).returncode), (0, 0))
                self.assertNotEqual(_run_bash(step_s, cwd=repo, env={**denv, "GO_ONLY": "", "HEAD_SHA": head_go}).returncode, 0)
            calls = log.read_text(encoding="utf-8")
            for expected in ("DEV_ENV|UNSET|UNSET|--go -- scripts/runtime_perf/run_runtime_perf_suite.sh", f"DIRECT_SUITE|UNSET|/tmp/target|--repo-root {dual_tmp}/runtime-perf-base", "DIRECT_SUITE|UNSET|/tmp/target|--repo-root", "DEV_ENV|UNSET|/tmp/target|--go -- python3 scripts/runtime_perf/compare_runtime_perf.py", "DIRECT_PY|UNSET|scripts/runtime_perf/compare_runtime_perf.py", f"--go -- python3 scripts/runtime_perf/build_runtime_perf_trend.py --run-dir artifacts/runtime-perf/head --output artifacts/runtime-perf/trend.json --summary artifacts/runtime-perf/trend.md --run-id 9 --run-attempt 2 --run-number 3 --sha {head_go}", f"DIRECT_PY|UNSET|scripts/runtime_perf/build_runtime_perf_trend.py --run-dir artifacts/runtime-perf/head --output artifacts/runtime-perf/trend.json --summary artifacts/runtime-perf/trend.md --run-id 9 --run-attempt 2 --run-number 3 --sha {merge_sha}"):
                self.assertIn(expected, calls)


def _parse_finite(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(tok)
    return val

def _pr_route_env(td: str, base_sha: str, event_sha: str, **extra: str) -> dict[str, str]:
    return {**os.environ, "RUNNER_TEMP": td, "EVENT_NAME": "pull_request", "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": event_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol", **extra}

def _setup_origin_route_repo(td: str, selector_bytes: bytes | None = None) -> tuple[Path, str, str, str, str]:
    origin, repo = Path(td) / "origin.git", Path(td) / "repo"
    _git(Path(td), "init", "--bare", "-q", str(origin))
    _git(Path(td), "init", "-q", str(repo))
    _git(repo, "remote", "add", "origin", str(origin))
    (repo / "tools").mkdir(parents=True)
    (repo / "tools" / "ci_test_relevance.py").write_bytes(SELECTOR_PATH.read_bytes() if selector_bytes is None else selector_bytes)
    _git(repo, "add", "tools/ci_test_relevance.py")
    base_sha = _commit_files(repo, {"clients/go/go.mod": "module example.com/go\n", "clients/go/a.go": "package a\n", "clients/rust/lib.rs": "pub fn x() {}\n"}, "base")
    _git(repo, "branch", "-M", "main")
    _git(repo, "checkout", "-q", "-b", "feat-go", base_sha)
    head_go = _commit_files(repo, {"clients/go/a.go": "package a\n// go\n"}, "go")
    _git(repo, "checkout", "-q", "-b", "feat-mix", base_sha)
    head_mix = _commit_files(repo, {"clients/go/a.go": "package a\n// mix\n", "clients/rust/lib.rs": "pub fn y() {}\n"}, "mix")
    _git(repo, "push", "-q", "origin", "main", "feat-go", "feat-mix")
    merge_sha = _commit_files(repo, {"README.md": "merge\n"}, "merge")
    _git(repo, "checkout", "--detach", "-q", merge_sha)
    return repo, base_sha, head_go, head_mix, merge_sha


class GoCiCodeqlAndDepsubCutoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.codeql_doc = yaml.safe_load(CODEQL_WORKFLOW.read_text(encoding="utf-8"))
        cls.depsub_doc = yaml.safe_load(DEPSUB_WORKFLOW.read_text(encoding="utf-8"))

    def test_codeql_workflow_wiring_and_matrix_routing(self) -> None:
        classify, analyze = self.codeql_doc["jobs"]["classify"], self.codeql_doc["jobs"]["analyze"]
        route_step = _step_by_id(self.codeql_doc, "classify", "go_route")
        route_s = route_step["run"]
        self.assertEqual((LEGACY_SELECTOR_BLOB in route_s, classify["outputs"], route_step["env"]), (True, {"go_only": "${{ steps.go_route.outputs.go_only }}", "base_sha": "${{ steps.go_route.outputs.base_sha }}", "head_sha": "${{ steps.go_route.outputs.head_sha }}", "event_sha": "${{ steps.go_route.outputs.event_sha }}", "matrix": "${{ steps.go_route.outputs.matrix }}"}, {"EVENT_NAME": "${{ github.event_name }}", "REPO_FULL_NAME": "${{ github.repository }}", "EVENT_SHA": "${{ github.sha }}", "PR_BASE_REF": "${{ github.event.pull_request.base.ref }}", "PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}", "PR_HEAD_SHA": "${{ github.event.pull_request.head.sha }}", "PR_HEAD_REPO": "${{ github.event.pull_request.head.repo.full_name }}"}))
        self.assertEqual((classify["permissions"], analyze["needs"], analyze["permissions"], analyze["strategy"]["matrix"], _step_by_name(self.codeql_doc, "analyze", "Checkout")["with"]["ref"], [s.get("name") for s in analyze["steps"]]), ({"contents": "read"}, "classify", {"actions": "read", "contents": "read", "security-events": "write"}, "${{ fromJson(needs.classify.outputs.matrix) }}", "${{ needs.classify.outputs.go_only == 'true' && needs.classify.outputs.head_sha || '' }}", ["Checkout", "Prepare OpenSSL bundle", "Initialize CodeQL", "Autobuild", "Perform CodeQL Analysis"]))
        go_m = [{"language": "go", "build-mode": "autobuild"}, {"language": "actions", "build-mode": "none"}]
        dual_m = [{"language": "go", "build-mode": "autobuild"}, {"language": "rust", "build-mode": "none"}, {"language": "actions", "build-mode": "none"}]
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            out_go = Path(td) / "go.out"
            self.assertEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, PR_HEAD_SHA=head_go, GITHUB_OUTPUT=str(out_go))).returncode, 0)
            kv_go = _parse_kv_output(out_go)
            self.assertEqual((kv_go["go_only"], kv_go["head_sha"], json.loads(kv_go["matrix"], parse_constant=_parse_finite, parse_float=_parse_finite)["include"]), ("true", head_go, go_m))
            for idx, ov in enumerate(({"PR_HEAD_SHA": head_mix}, {"EVENT_NAME": "push", "PR_HEAD_SHA": ""}, {"EVENT_NAME": "schedule", "PR_HEAD_SHA": ""}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REPO": "fork/rubin-protocol"})):
                out_p = Path(td) / f"dual_{idx}.out"
                self.assertEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_p), **ov)).returncode, 0)
                kv = _parse_kv_output(out_p)
                self.assertEqual((kv["go_only"], json.loads(kv["matrix"], parse_constant=_parse_finite, parse_float=_parse_finite)["include"]), ("false", dual_m))
            _git(repo, "checkout", "--detach", "-q", base_sha)
            broken_base = _commit_files(repo, {"tools/ci_test_relevance.py": "raise SystemExit(1)\n"}, "broken")
            broken_head = _commit_files(repo, {"clients/go/a.go": "package a\n// broken\n"}, "broken head")
            for idx, bad in enumerate(({"PR_BASE_SHA": merge_sha, "PR_HEAD_SHA": head_go}, {"PR_HEAD_SHA": "not-a-sha"}, {"PR_BASE_SHA": broken_base, "PR_HEAD_SHA": broken_head})):
                bad_out = Path(td) / f"bad_{idx}.out"
                self.assertNotEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(bad_out), **bad)).returncode, 0)
                self.assertFalse(bad_out.exists())

    def test_depsub_workflow_wiring_and_snapshot_routing(self) -> None:
        job = self.depsub_doc["jobs"]["dependency-submission"]
        steps, route_step, submit = job["steps"], _step_by_id(self.depsub_doc, "dependency-submission", "go_route"), _step_by_name(self.depsub_doc, "dependency-submission", "Submit dependency snapshot")
        route_s = route_step["run"]
        self.assertEqual((LEGACY_SELECTOR_BLOB in route_s, route_step["env"]), (True, {"EVENT_NAME": "${{ github.event_name }}", "REPO_FULL_NAME": "${{ github.repository }}", "EVENT_SHA": "${{ github.sha }}", "PR_BASE_REF": "${{ github.event.pull_request.base.ref }}", "PR_BASE_SHA": "${{ github.event.pull_request.base.sha }}", "PR_HEAD_SHA": "${{ github.event.pull_request.head.sha }}", "PR_HEAD_REF": "${{ github.event.pull_request.head.ref }}", "PR_HEAD_REPO": "${{ github.event.pull_request.head.repo.full_name }}"}))
        self.assertEqual((self.depsub_doc["permissions"], job["if"], len(steps), steps[0]["with"]["fetch-depth"], steps[1]["uses"].startswith("step-security/harden-runner@"), steps[2]["id"], steps[3]["name"], submit["uses"], submit["with"]), ({"contents": "write", "id-token": "write"}, "github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository", 4, 0, True, "go_route", "Submit dependency snapshot", "advanced-security/component-detection-dependency-submission-action@9887d3a4295305f4e7b03a1cfdb2099d44cadf52", {"detectorsCategories": "${{ steps.go_route.outputs.detectors_categories }}", "correlator": "${{ steps.go_route.outputs.correlator }}", "fail-on-empty": "${{ steps.go_route.outputs.fail_on_empty }}", "snapshot-sha": "${{ steps.go_route.outputs.snapshot_sha }}", "snapshot-ref": "${{ steps.go_route.outputs.snapshot_ref }}"}))
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, head_mix, merge_sha = _setup_origin_route_repo(td)
            out_go = Path(td) / "go.out"
            self.assertEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, PR_HEAD_SHA=head_go, PR_HEAD_REF="feat-go", GITHUB_OUTPUT=str(out_go))).returncode, 0)
            kv_go = _parse_kv_output(out_go)
            self.assertEqual((kv_go["go_only"], kv_go["detectors_categories"], kv_go["correlator"], kv_go["fail_on_empty"], kv_go["snapshot_sha"], kv_go["snapshot_ref"], _git(repo, "rev-parse", "HEAD")), ("true", "GoMod", "repo-manifests-go-pr", "true", head_go, "refs/heads/feat-go", head_go))
            for idx, ov in enumerate(({"PR_HEAD_SHA": head_mix, "PR_HEAD_REF": "feat-mix"}, {"EVENT_NAME": "push", "PR_HEAD_SHA": "", "PR_HEAD_REF": ""}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go", "PR_HEAD_REPO": "fork/rubin-protocol"})):
                _git(repo, "checkout", "--detach", "-q", merge_sha)
                out_p = Path(td) / f"dual_{idx}.out"
                self.assertEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(out_p), **ov)).returncode, 0)
                kv = _parse_kv_output(out_p)
                self.assertEqual((kv["go_only"], kv["detectors_categories"], kv["correlator"], kv["fail_on_empty"], kv["snapshot_sha"], kv["snapshot_ref"], _git(repo, "rev-parse", "HEAD")), ("false", "Cargo,GoMod", "repo-manifests", "false", "", "", merge_sha))
            _git(repo, "push", "-q", "origin", f"{head_go}:refs/heads/main")
            for idx, bad in enumerate(({"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "main"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-mix"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "missing-branch"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": ""}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "bad..ref"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "bad ref"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat\tgo"}, {"PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-*"}, {"PR_BASE_SHA": merge_sha, "PR_HEAD_SHA": head_go, "PR_HEAD_REF": "feat-go"})):
                bad_out = Path(td) / f"bad_{idx}.out"
                self.assertNotEqual(_run_bash(route_s, cwd=repo, env=_pr_route_env(td, base_sha, merge_sha, GITHUB_OUTPUT=str(bad_out), **bad)).returncode, 0)
                self.assertFalse(bad_out.exists())

    def test_codeql_and_depsub_recognize_legacy_selector_blob(self) -> None:
        if subprocess.run(["git", "cat-file", "-e", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, check=False).returncode != 0:
            self.skipTest("legacy selector blob absent from shallow clone")
        legacy_bytes = subprocess.run(["git", "cat-file", "blob", LEGACY_SELECTOR_BLOB], cwd=REPO_ROOT, stdout=subprocess.PIPE, check=True).stdout
        codeql_s, depsub_s = _step_by_id(self.codeql_doc, "classify", "go_route")["run"], _step_by_id(self.depsub_doc, "dependency-submission", "go_route")["run"]
        with tempfile.TemporaryDirectory() as td:
            repo, base_sha, head_go, _, _ = _setup_origin_route_repo(td, selector_bytes=legacy_bytes)
            out_cql, out_dep = Path(td) / "cql.out", Path(td) / "dep.out"
            self.assertEqual((_run_bash(codeql_s, cwd=repo, env=_pr_route_env(td, base_sha, head_go, PR_HEAD_SHA=head_go, PR_HEAD_REF="feat-go", GITHUB_OUTPUT=str(out_cql))).returncode, _run_bash(depsub_s, cwd=repo, env=_pr_route_env(td, base_sha, head_go, PR_HEAD_SHA=head_go, PR_HEAD_REF="feat-go", GITHUB_OUTPUT=str(out_dep))).returncode), (0, 0))
            kv_cql, kv_dep = _parse_kv_output(out_cql), _parse_kv_output(out_dep)
            self.assertEqual((_git(repo, "rev-parse", f"{base_sha}:tools/ci_test_relevance.py"), kv_cql["go_only"], len(json.loads(kv_cql["matrix"], parse_constant=_parse_finite, parse_float=_parse_finite)["include"]), kv_dep["go_only"], kv_dep["detectors_categories"], kv_dep["correlator"], kv_dep["fail_on_empty"], kv_dep["snapshot_sha"], kv_dep["snapshot_ref"]), (LEGACY_SELECTOR_BLOB, "false", 3, "false", "Cargo,GoMod", "repo-manifests", "false", "", ""))


if __name__ == "__main__":
    unittest.main()
