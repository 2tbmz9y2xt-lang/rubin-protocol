#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "check_workflow_yaml_syntax",
    TOOLS_DIR / "check_workflow_yaml_syntax.py",
)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("failed to load check_workflow_yaml_syntax module")
m = importlib.util.module_from_spec(_SPEC)
sys.modules["check_workflow_yaml_syntax"] = m
_SPEC.loader.exec_module(m)

HAS_PYYAML = m.load_yaml_module() is not None

WORKFLOWS_DIR = TOOLS_DIR.parent / ".github" / "workflows"
ACTION_PATH = TOOLS_DIR.parent / ".github" / "actions" / "openssl-bundle" / "action.yml"
ACTION_REF = "./.github/actions/openssl-bundle"
BUILDER = "scripts/crypto/openssl/build-openssl-bundle.sh"
CHECKSUMS = "scripts/crypto/openssl/source-checksums.sha256"
CALLERS = (
    ("ci.yml", "test", "steps.test_gate.outputs.run_test == 'true'", None, {}),
    ("ci.yml", "go_race_node", None, None, {}),
    ("ci.yml", "formal_refinement", "steps.formal_gate.outputs.run_formal == 'true'", "openssl", {}),
    ("ci.yml", "conformance_fixtures_drift", None, None, {}),
    ("ci.yml", "security_ai", None, None, {}),
    ("codeql.yml", "analyze", "matrix.language == 'go' || matrix.language == 'rust'", None, {}),
    ("codacy-coverage.yml", "coverage", None, None, {}),
    ("combined-load-nightly.yml", "combined-load", None, "openssl", {}),
    ("fips-only-nightly.yml", "fips-only-smoke", None, "openssl", {}),
    ("fuzz-nightly.yml", "prepare", None, None,
     {"cache-key-prefix": "openssl-bundle-mldsa-verified", "cache-revision": "v1"}),
    ("fuzz-nightly.yml", "fuzz-stage2", None, None,
     {"cache-key-prefix": "openssl-bundle-mldsa-verified", "cache-revision": "v1"}),
    ("fuzz-nightly.yml", "fuzz-rust", None, None, {}),
    ("kani.yml", "kani", "steps.scope.outputs.run == 'true'", None, {}),
    ("runtime-perf-guardrails.yml", "runtime-perf", None, "openssl", {}),
    ("security-supply-chain-nightly.yml", "rust-miri", None, None, {}),
    ("security-supply-chain-nightly.yml", "cargo-mutants", None, None, {}),
)
# (workflow, job, step the action follows, step it precedes); "run:X" names the step whose run has X.
PLACEMENTS = (
    ("kani.yml", "kani", "Install cached-or-pinned Kani toolchain", "Run Kani proofs"),
    ("fuzz-nightly.yml", "fuzz-rust", None, "run:cargo fuzz"),
    ("security-supply-chain-nightly.yml", "rust-miri", "Install Rust nightly with miri", "Run bounded miri target"),
    ("security-supply-chain-nightly.yml", "cargo-mutants", "Install pinned cargo-mutants", "Run bounded cargo-mutants target"),
    ("ci.yml", "security_ai", "Install cargo-audit", "Security precheck gate"),
    ("codeql.yml", "analyze", "Checkout", "Initialize CodeQL"),
    ("fuzz-nightly.yml", "prepare", None, "run:--check-inventory"),
)


def step_index(steps: list, key: str) -> int:
    if key.startswith("run:"):
        return next(i for i, step in enumerate(steps) if key[4:] in str(step.get("run", "")))
    return next(i for i, step in enumerate(steps) if step.get("name") == key)


def workflow_files() -> list[Path]:
    return sorted(p for p in WORKFLOWS_DIR.iterdir() if p.suffix in (".yml", ".yaml"))


def job_steps(document: object) -> list[tuple[str, list]]:
    return [(job_id, (job or {}).get("steps") or [])
            for job_id, job in ((document or {}).get("jobs") or {}).items()]

def _git_cmd(repo: Path, *args: str) -> str:
    cmd = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=t@example.com", *args]
    return subprocess.run(cmd, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True).stdout.strip()

def _commit_tree(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git_cmd(repo, "add", rel)
    _git_cmd(repo, "commit", "-m", msg)
    return _git_cmd(repo, "rev-parse", "HEAD")

def _parse_finite(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(tok)
    return val

def _classify_codeql(script: str, repo: Path, base_sha: str, head_sha: str, event_sha: str, td: str, tag: str, *, event_name: str = "pull_request") -> dict[str, str]:
    out = Path(td) / f"{tag}.out"
    proc = subprocess.run(["bash", "-c", script], cwd=repo, env={**os.environ, "RUNNER_TEMP": td, "GITHUB_OUTPUT": str(out), "EVENT_NAME": event_name, "REPO_FULL_NAME": "2tbmz9y2xt-lang/rubin-protocol", "EVENT_SHA": event_sha, "PR_BASE_REF": "main", "PR_BASE_SHA": base_sha, "PR_HEAD_SHA": head_sha, "PR_HEAD_REPO": "2tbmz9y2xt-lang/rubin-protocol"}, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"codeql classify failed: {proc.stderr}")
    res: dict[str, str] = {}
    for key, val in (line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines()):
        if key in res:
            raise AssertionError(f"duplicate key: {key}")
        res[key] = val
    return res

def _matrix_profile(raw: str) -> tuple[list[tuple[str, str]], list[str], list[str], list[str]]:
    entries = json.loads(raw, parse_constant=_parse_finite, parse_float=_parse_finite)["include"]
    return ([(e["language"], e["build-mode"]) for e in entries], [e["language"] for e in entries if e["language"] in {"go", "rust"}], [e["language"] for e in entries if e["build-mode"] == "autobuild"], [f"/language:{e['language']}" for e in entries])

class WorkflowYamlSyntaxTests(unittest.TestCase):
    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_validate_paths_accepts_valid_yaml(self):
        with tempfile.TemporaryDirectory() as td:
            workflow = Path(td) / "ok.yml"
            workflow.write_text("name: test\non: [push]\njobs: {}\n", encoding="utf-8")

            ok, message = m.validate_paths([workflow])

        self.assertTrue(ok)
        self.assertIn("OK: parsed 1 workflow file", message)

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_validate_paths_rejects_invalid_yaml(self):
        with tempfile.TemporaryDirectory() as td:
            workflow = Path(td) / "bad.yml"
            workflow.write_text("name: [broken\n", encoding="utf-8")

            ok, message = m.validate_paths([workflow])

        self.assertFalse(ok)
        self.assertIn("invalid workflow yaml", message)

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_validate_paths_rejects_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as td:
            workflow = Path(td) / "bad-encoding.yml"
            workflow.write_bytes(b"\xff\xfe\xfd")

            ok, message = m.validate_paths([workflow])

        self.assertFalse(ok)
        self.assertIn("invalid workflow yaml encoding", message)

    def test_validate_paths_rejects_oversized_yaml(self):
        with tempfile.TemporaryDirectory() as td:
            workflow = Path(td) / "huge.yml"
            workflow.write_text("a" * (m.MAX_WORKFLOW_YAML_BYTES + 1), encoding="utf-8")

            ok, message = m.validate_paths([workflow])

        self.assertFalse(ok)
        self.assertIn("workflow yaml too large", message)

    def test_validate_paths_skips_when_pyyaml_missing(self):
        with tempfile.TemporaryDirectory() as td:
            workflow = Path(td) / "ok.yml"
            workflow.write_text("name: test\n", encoding="utf-8")

            with mock.patch.object(m, "load_yaml_module", return_value=None):
                ok, message = m.validate_paths([workflow])

        self.assertTrue(ok)
        self.assertIn("SKIP: PyYAML unavailable", message)


def _pinned_action(uses: str) -> str | None:
    """Returns the text before a trailing `@` and 40 lowercase hex digits, or None without that pin."""
    match = re.fullmatch(r"(.*)@[0-9a-f]{40}", uses)
    return match.group(1) if match else None


class OpenSSLBundleCacheIdentityTests(unittest.TestCase):
    def test_runtime_perf_paths_own_every_bundle_input(self):
        text = (WORKFLOWS_DIR / "runtime-perf-guardrails.yml").read_text(encoding="utf-8")
        for path in ("scripts/crypto/openssl/VERSION", CHECKSUMS, BUILDER,
                     ".github/actions/openssl-bundle/action.yml"):
            self.assertIn(f"      - '{path}'", text)

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_composite_action_owns_versioned_cache_and_builder(self):
        yaml = m.load_yaml_module()
        action = yaml.safe_load(ACTION_PATH.read_text(encoding="utf-8"))
        self.assertEqual(action["runs"]["using"], "composite")
        self.assertEqual(action["inputs"]["cache-key-prefix"]["default"], "openssl-bundle")
        self.assertEqual(action["inputs"]["cache-revision"]["default"], "v3")
        steps = action["runs"]["steps"]
        cache_steps = [step for step in steps if str(step.get("uses", "")).startswith("actions/cache@")]
        self.assertEqual(len(cache_steps), 1)
        self.assertEqual(
            _pinned_action(cache_steps[0]["uses"]),
            "actions/cache",
        )
        version_step = next(step for step in steps if step.get("id") == "version")
        self.assertLess(steps.index(version_step), steps.index(cache_steps[0]))
        self.assertLess(version_step["run"].index("--check-selection"),
                        version_step["run"].index("GITHUB_OUTPUT"))
        settings = cache_steps[0]["with"]
        self.assertEqual(
            str(settings["path"]).splitlines(),
            [
                "~/.cache/rubin-openssl/bundle-${{ steps.version.outputs.value }}",
                "~/.cache/rubin-openssl/work/openssl-${{ steps.version.outputs.value }}.tar.gz",
            ],
        )
        self.assertEqual(
            settings["key"],
            "${{ inputs.cache-key-prefix }}-${{ runner.os }}-${{ steps.version.outputs.value }}-"
            "${{ inputs.cache-revision }}-${{ hashFiles('scripts/crypto/openssl/source-checksums.sha256', 'scripts/crypto/openssl/build-openssl-bundle.sh', '.github/actions/openssl-bundle/action.yml') }}",
        )
        self.assertNotIn("restore-keys", settings)
        prepare = next(step for step in steps if step.get("id") == "prepare")
        self.assertEqual(prepare["env"]["OPENSSL_VERSION"], "${{ steps.version.outputs.value }}")
        self.assertIn(BUILDER, prepare["run"])
        expected_outputs = {
            name: {"description": action["outputs"][name]["description"],
                   "value": f"${{{{ steps.prepare.outputs.{name} }}}}"}
            for name in ("openssl_dir", "openssl_modules", "openssl_conf", "pkg_config_path", "ld_library_path")
        }
        self.assertEqual(action["outputs"], expected_outputs)

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_exact_workflow_jobs_use_the_composite_action(self):
        yaml = m.load_yaml_module()
        expected = {(path, job) for path, job, *_ in CALLERS}
        observed = set()

        for path in workflow_files():
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_id, steps in job_steps(document):
                for step in (item for item in steps if isinstance(item, dict)):
                    self.assertNotIn(BUILDER, str(step.get("run", "")), f"{path.name}:{job_id}: direct builder call bypasses the composite action")
                    self.assertNotIn("~/.cache/rubin-openssl/", str(step), f"{path.name}:{job_id}: versioned cache path is duplicated")
                calls = [step for step in steps if isinstance(step, dict) and step.get("uses") == ACTION_REF]
                if calls:
                    self.assertEqual(len(calls), 1, f"{path.name}:{job_id}: duplicate OpenSSL action call")
                    observed.add((path.name, job_id))

        self.assertEqual(observed, expected)

        for path_name, job_id, expected_if, expected_id, expected_with in CALLERS:
            document = yaml.safe_load((WORKFLOWS_DIR / path_name).read_text(encoding="utf-8"))
            steps = document["jobs"][job_id]["steps"]
            call = next(step for step in steps if step.get("uses") == ACTION_REF)
            self.assertEqual(call.get("if"), expected_if, f"{path_name}:{job_id}: condition changed")
            self.assertEqual(call.get("id"), expected_id, f"{path_name}:{job_id}: output id changed")
            self.assertEqual(call.get("with") or {}, expected_with, f"{path_name}:{job_id}: cache identity changed")

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_action_call_sits_between_its_named_steps(self):
        yaml = m.load_yaml_module()
        for path_name, job_id, after, before in PLACEMENTS:
            with self.subTest(workflow=path_name, job=job_id):
                steps = yaml.safe_load((WORKFLOWS_DIR / path_name).read_text(encoding="utf-8"))["jobs"][job_id]["steps"]
                call = next(i for i, step in enumerate(steps) if step.get("uses") == ACTION_REF)
                if after is not None:
                    self.assertGreater(call, step_index(steps, after), "action runs before its install step")
                self.assertLess(call, step_index(steps, before), "action runs after the step that needs it")

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_no_workflow_step_installs_the_distribution_openssl_package(self):
        yaml = m.load_yaml_module()
        for path in workflow_files():
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_id, steps in job_steps(document):
                for step in (item for item in steps if isinstance(item, dict)):
                    self.assertNotIn("libssl-dev", str(step.get("run", "")), f"{path.name}:{job_id}: distribution OpenSSL package bypasses the bundle")

    @unittest.skipUnless(HAS_PYYAML, "PyYAML unavailable")
    def test_codeql_routed_matrices_bind_openssl_and_analysis_steps(self):
        doc = m.load_yaml_module().safe_load((WORKFLOWS_DIR / "codeql.yml").read_text(encoding="utf-8"))
        script = next(step["run"] for step in doc["jobs"]["classify"]["steps"] if step.get("id") == "go_route")
        analyze, steps = doc["jobs"]["analyze"], doc["jobs"]["analyze"]["steps"]
        self.assertEqual((analyze["strategy"]["matrix"], steps[step_index(steps, "Checkout")]["with"]["ref"]), ("${{ fromJson(needs.classify.outputs.matrix) }}", "${{ needs.classify.outputs.go_only == 'true' && needs.classify.outputs.head_sha || '' }}"))
        self.assertTrue(step_index(steps, "Checkout") < step_index(steps, "Prepare OpenSSL bundle") < step_index(steps, "Initialize CodeQL"))
        ssl_step, init_step, build_step, done_step = (steps[step_index(steps, n)] for n in ("Prepare OpenSSL bundle", "Initialize CodeQL", "Autobuild", "Perform CodeQL Analysis"))
        self.assertEqual((ssl_step.get("if"), ssl_step.get("uses"), init_step.get("if"), build_step.get("if"), done_step.get("if"), _pinned_action(init_step["uses"]), _pinned_action(build_step["uses"]), _pinned_action(done_step["uses"]), len({s["uses"].rpartition("@")[2] for s in (init_step, build_step, done_step)}), init_step["with"], done_step["with"]["category"]), ("matrix.language == 'go' || matrix.language == 'rust'", ACTION_REF, None, "matrix.build-mode == 'autobuild'", None, "github/codeql-action/init", "github/codeql-action/autobuild", "github/codeql-action/analyze", 1, {"languages": "${{ matrix.language }}", "build-mode": "${{ matrix.build-mode }}", "config-file": "./.github/codeql/codeql-config.yml"}, "/language:${{ matrix.language }}"))
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            _git_cmd(Path(td), "init", "-q", str(repo))
            base_sha = _commit_tree(repo, {"tools/ci_test_relevance.py": (TOOLS_DIR / "ci_test_relevance.py").read_text(encoding="utf-8"), "clients/go/go.mod": "module example.com/go\n", "clients/go/a.go": "package a\n", "clients/rust/lib.rs": "pub fn x() {}\n"}, "base")
            head_go = _commit_tree(repo, {"clients/go/a.go": "package a\n// go\n"}, "go")
            _git_cmd(repo, "checkout", "-q", base_sha)
            head_mix = _commit_tree(repo, {"clients/go/a.go": "package a\n// mix\n", "clients/rust/lib.rs": "pub fn y() {}\n"}, "mix")
            event_sha = _commit_tree(repo, {"README.md": "merge\n"}, "merge")
            for tag, ev, head, want in (("go", "pull_request", head_go, ("true", base_sha, head_go, event_sha, [("go", "autobuild"), ("actions", "none")], ["go"], ["go"], ["/language:go", "/language:actions"])), ("mix", "pull_request", head_mix, ("false", base_sha, head_mix, event_sha, [("go", "autobuild"), ("rust", "none"), ("actions", "none")], ["go", "rust"], ["go"], ["/language:go", "/language:rust", "/language:actions"])), ("push", "push", "", ("false", "", event_sha, event_sha, [("go", "autobuild"), ("rust", "none"), ("actions", "none")], ["go", "rust"], ["go"], ["/language:go", "/language:rust", "/language:actions"]))):
                self.assertNotEqual(head, event_sha)
                kv = _classify_codeql(script, repo, base_sha, head, event_sha, td, tag, event_name=ev)
                self.assertEqual((kv["go_only"], kv["base_sha"], kv["head_sha"], kv["event_sha"], *_matrix_profile(kv["matrix"])), want)


if __name__ == "__main__":
    unittest.main()
