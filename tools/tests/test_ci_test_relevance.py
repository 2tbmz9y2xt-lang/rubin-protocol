from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from tools import ci_test_relevance as subject


BASE_OID = "a" * 40
HEAD_OID = "b" * 40
GENESIS_G = "clients/go/node/chainstate.go"
GENESIS_K = "clients/go/consensus/block_parse.go"
GENESIS_J = "conformance/fixtures/CV-DEVNET-GENESIS.json"
GENESIS_V = "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisVectors.lean"
GENESIS_D = (
    "conformance/fixtures/devnet/devnet-vault-create-01.json",
    "conformance/fixtures/devnet/devnet-htlc-claim-01.json",
    "conformance/fixtures/devnet/devnet-multisig-spend-01.json",
)
EXPECTED_GENESIS_C = (
    "tools/gen_cv_da_integrity.py", "tools/gen_conformance_matrix.py", "conformance/runner/run_cv_bundle.py", "conformance/runner/test_run_cv_bundle_go_profile.py",
    "conformance/fixtures/CV-BLOCK-BASIC.json", "conformance/fixtures/CV-DA-INTEGRITY.json", "conformance/fixtures/CV-DEVNET-CHAIN.json", "conformance/fixtures/CV-DEVNET-GENESIS.json",
    "conformance/fixtures/devnet/devnet-vault-create-01.json", "conformance/fixtures/devnet/devnet-htlc-claim-01.json", "conformance/fixtures/devnet/devnet-multisig-spend-01.json",
    "conformance/fixtures/CV-DEVNET-MATURITY.json", "conformance/fixtures/CV-DEVNET-SIGHASH-CHAINID.json", "conformance/fixtures/CV-DEVNET-SUBSIDY.json", "conformance/fixtures/CV-POW.json",
    "conformance/fixtures/CV-PV-CACHE.json", "conformance/fixtures/CV-PV-CURSOR.json", "conformance/fixtures/CV-PV-DA.json", "conformance/fixtures/CV-PV-DAG.json",
    "conformance/fixtures/CV-PV-ERR.json", "conformance/fixtures/CV-PV-MIXED.json", "conformance/fixtures/CV-PV-STRESS.json", "conformance/fixtures/CV-REPLAY.json",
    "conformance/fixtures/CV-SIG.json", "conformance/fixtures/CV-SUBSIDY.json", "conformance/fixtures/CV-TIMESTAMP.json", "conformance/fixtures/protocol/da_admission_expected_v1.json",
    "conformance/fixtures/CHANGELOG.md", "conformance/MATRIX.md",
    "rubin-formal/RubinFormal/BlockBasicV1.lean", "rubin-formal/RubinFormal/BlockHeaderRoundtrip.lean", "rubin-formal/RubinFormal/WitnessCommitmentSelectorCases.lean",
    "rubin-formal/RubinFormal/Conformance/CVBlockBasicVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDaIntegrityVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetChainVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVDevnetMaturityVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetSighashChainidVectors.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVDevnetSubsidyVectors.lean", "rubin-formal/RubinFormal/Conformance/CVPowVectors.lean", "rubin-formal/RubinFormal/Conformance/CVReplayVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVSigVectors.lean", "rubin-formal/RubinFormal/Conformance/CVSubsidyVectors.lean", "rubin-formal/RubinFormal/Conformance/CVTimestampVectors.lean",
    "rubin-formal/RubinFormal/Conformance/CVBlockBasicReplay.lean", "rubin-formal/RubinFormal/Conformance/CVDaIntegrityReplay.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetChainReplay.lean",
    "rubin-formal/RubinFormal/Conformance/CVDevnetGenesisReplay.lean", "rubin-formal/RubinFormal/Conformance/CVDevnetSubsidyReplay.lean", "rubin-formal/RubinFormal/Conformance/CVPowReplay.lean",
    "rubin-formal/RubinFormal/Conformance/CVReplayReplay.lean", "rubin-formal/RubinFormal/Conformance/CVSigReplay.lean", "rubin-formal/RubinFormal/Conformance/CVSubsidyReplay.lean",
    "rubin-formal/RubinFormal/Conformance/CVTimestampReplay.lean", "rubin-formal/traces/go_trace_v1.jsonl",
    "rubin-formal/RubinFormal/Refinement/GoTraceV1.lean", "rubin-formal/RubinFormal/Refinement/GoTraceV1Check.lean",
    "rubin-formal/RubinFormal/BlockTimestampBehavioral.lean", "rubin-formal/RubinFormal/DaIntegrityBehavioral.lean", "rubin-formal/RubinFormal/ErrorPriority.lean",
    "rubin-formal/proof_coverage.json", "rubin-formal/refinement_bridge.json", "tools/check_formal_coverage.py", "tools/tests/test_check_formal_coverage.py",
)
PIN_J0 = "1f9afea05a1f2afbcea1665be57dbc516f736e02"
PIN_J1 = "30c9fcb21cfba94ce3b0beeb5b834553a5588803"
PIN_R = "fb6964b99cbeeb8a718f10058f423931f8a697c7"


def _pinned_action(uses: str) -> str | None:
    """Returns the text before a trailing `@` and 40 lowercase hex digits, or None without that pin."""
    match = re.fullmatch(r"(.*)@[0-9a-f]{40}", uses)
    return match.group(1) if match else None


def diff(*records):
    return b"".join(b"\0".join(item.encode() for item in record) + b"\0" for record in records)


def tree_bytes(entries: dict[str, str]) -> bytes:
    oid = "0" * 40
    return b"".join(f"{mode} {'commit' if mode == '160000' else 'blob'} {oid}\t{path}\0".encode("utf-8") for path, mode in sorted(entries.items()))

def _rev_parse_reply(target: str, head_oid: str, codes: tuple[int, int, int]) -> tuple[int, bytes]:
    if target.startswith(BASE_OID):
        return codes[0], f"{BASE_OID}\n".encode()
    if target.startswith(HEAD_OID):
        return codes[1], f"{HEAD_OID}\n".encode()
    if target.startswith(subject.ZERO_OID):
        return codes[0], f"{subject.ZERO_OID}\n".encode()
    return codes[2], f"{head_oid}\n".encode()

def ls_entry_bytes(mode: str, obj_type: str, oid: str, path: str) -> bytes:
    return f"{mode} {obj_type} {oid}\t{path}\0".encode("utf-8")

def _ls_tree_reply(
    command: list[str], b_out: bytes, h_out: bytes, ls_b_code: int, ls_h_code: int,
    entry_b: dict[str, tuple[int, bytes]], entry_h: dict[str, tuple[int, bytes]],
) -> tuple[int, bytes]:
    if "-r" not in command and "--" in command:
        rev = command[command.index("--") - 1]
        table = entry_b if rev == BASE_OID else entry_h
        return table.get(command[-1], (0, b""))
    return (ls_b_code, b_out) if command[-1] == BASE_OID else (ls_h_code, h_out)

def go_runner(
    payload=b"M\0clients/go/node/a.go\0", *, tree_b: dict[str, str] | None = None, tree_h: dict[str, str] | None = None,
    head_oid: str = HEAD_OID, base_code: int = 0, head_code: int = 0, checkout_code: int = 0,
    ancestor_code: int = 0, status_code: int = 0, status_out: bytes = b"", diff_code: int = 0, diff_stderr: bytes = b"",
    ls_b_code: int = 0, ls_h_code: int = 0, ls_b_out: bytes | None = None, ls_h_out: bytes | None = None,
    entry_b: dict[str, tuple[int, bytes]] | None = None, entry_h: dict[str, tuple[int, bytes]] | None = None,
):
    default_tree = {"clients/go/go.mod": "100644", "conformance/go.mod": "100644", "clients/go/node/a.go": "100644"}
    b_out = tree_bytes(default_tree if tree_b is None else tree_b) if ls_b_out is None else ls_b_out
    h_out = tree_bytes(default_tree if tree_h is None else tree_h) if ls_h_out is None else ls_h_out
    rev_codes, eb, eh = (base_code, head_code, checkout_code), (entry_b or {}), (entry_h or {})

    def run(command, **_kwargs):
        sub, err = command[1], b""
        if sub == "rev-parse":
            code, out = _rev_parse_reply(command[-1], head_oid, rev_codes)
        elif sub == "merge-base":
            code, out = ancestor_code, b""
        elif sub == "status":
            code, out = status_code, status_out
        elif sub == "ls-tree":
            code, out = _ls_tree_reply(command, b_out, h_out, ls_b_code, ls_h_code, eb, eh)
        else:
            code, out, err = diff_code, payload, diff_stderr
        return subprocess.CompletedProcess(command, code, out, err)

    return run

def _genesis_tree(*extra_paths: str) -> dict[str, str]:
    tree = {"clients/go/go.mod": "100644", "conformance/go.mod": "100644", GENESIS_G: "100644", GENESIS_K: "100644", "conformance/devnetcv/devnetcv.go": "100644"}
    tree.update(dict.fromkeys(EXPECTED_GENESIS_C, "100644"))
    tree.update(dict.fromkeys(extra_paths, "100644"))
    return tree

def _without_path(tree: dict[str, str], path: str) -> dict[str, str]:
    out = dict(tree)
    out.pop(path, None)
    return out

def git_run(repo: Path, *args: str) -> str:
    cmd = ["git", "-c", "commit.gpgsign=false", "-c", "user.name=Test", "-c", "user.email=t@example.com", *args]
    return subprocess.run(cmd, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", check=True).stdout.strip()

def commit_file(repo: Path, rel: str, content: str, msg: str) -> str:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    git_run(repo, "add", rel)
    git_run(repo, "commit", "-m", msg)
    return git_run(repo, "rev-parse", "HEAD")


def runner(payload=b"M\0docs/readme.md\0", *, verify_code=0, ancestor_code=0, diff_code=0):
    def run(command, **_kwargs):
        if command[1] == "rev-parse":
            code, output = verify_code, b"base\n"
        elif command[1] == "merge-base":
            code, output = ancestor_code, b""
        else:
            code, output = diff_code, payload
        return subprocess.CompletedProcess(command, code, output, b"")
    return run


class TestRelevanceTests(unittest.TestCase):
    def decision(self, payload):
        return subject.decide("pull_request", "a" * 40, runner(payload), lambda _path: False)

    def test_profile_rows_and_nearest_misses(self):
        cases = {
            ".gitattributes": True, ".github/workflows/ci.yml": True, ".node-version": True,
            "go.work": True, "go.work.sum": True,
            "rust-toolchain": True, "rust-toolchain.toml": True,
            "rustfmt.toml": True, ".rustfmt.toml": True,
            "clippy.toml": True, ".clippy.toml": True,
            "evidence/.gitattributes": True, "evidence/runtime-perf/.gitattributes": True,
            "evidence/runtime-perf/RUST_RUNTIME_PERF_GUARDRAILS.md": True,
            ".cargo/config": True, ".cargo/config.toml": True,
            ".github/actions/a/action.yml": True, "clients/go/x.go": True,
            "conformance/x.go": True, "scripts/x.sh": True, "tools/x.py": True, "vendor/modules.txt": True,
            ".cargo": False, ".cargos/config.toml": False,
            "client/x.go": False, "tool/x.py": False, "script/x.sh": False,
            ".github/workflows/ci.yaml": False, "rust-toolchain.toml.bak": False,
            "vendorized/modules.txt": False,
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(self.decision(diff(("M", path))).run_test, expected)

    def test_add_delete_modify_type_change_and_mixed_diffs(self):
        for status in "ADMT":
            with self.subTest(status=status):
                self.assertTrue(self.decision(diff((status, ".node-version"))).run_test)
        self.assertFalse(self.decision(diff(("D", "docs/readme.md"))).run_test)
        self.assertTrue(self.decision(diff(("M", "docs/readme.md"), ("M", "tools/x.py"))).run_test)

    def test_rename_and_copy_check_both_paths(self):
        for status in ("R100", "R085", "C100", "C075"):
            for old, new in (("docs/a.md", "tools/a.py"), ("tools/a.py", "docs/a.md")):
                with self.subTest(status=status, old=old, new=new):
                    self.assertTrue(self.decision(diff((status, old, new))).run_test)
        self.assertFalse(self.decision(diff(("R090", "docs/a.md", "docs/b.md"))).run_test)

    def test_malformed_empty_unknown_and_invalid_records_run(self):
        payloads = (
            b"", b"\0", b"M\0docs/a.md", b"R\0a\0b\0", b"R101\0a\0b\0", b"M\0./clients/go/node/a.go\0", b"M\0clients/go//a.go\0", b"M\0C:/clients/go/node/a.go\0",
            b"Cabc\0a\0b\0", b"X\0a\0", b"M\0\0", b"M\0../a\0",
            b"M\0/a\0", b"M\0\xff\0", b"M\0a\\b\0", b"M\0a\nb\0",
            b"M\0a\rb\0", b"M\0a\tb\0", b"M\0a\x7fb\0",
        )
        payloads += tuple(
            b"M\0a" + chr(codepoint).encode("utf-8") + b"b\0"
            for codepoint in range(0x80, 0xA0)
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                dec = self.decision(payload)
                self.assertEqual((dec.run_test, dec.reason.startswith("test input:")), (True, False))

    def test_events_and_git_errors_run(self):
        self.assertTrue(subject.decide("push", "", runner()).run_test)
        self.assertTrue(subject.decide("pull_request", "", runner()).run_test)
        self.assertTrue(subject.decide("pull_request", "main", runner()).run_test)
        self.assertTrue(subject.decide("pull_request", "a" * 40, runner(verify_code=1), lambda _path: False).run_test)
        self.assertTrue(subject.decide("pull_request", "a" * 40, runner(ancestor_code=1), lambda _path: False).run_test)
        self.assertTrue(subject.decide("pull_request", "a" * 40, runner(diff_code=1), lambda _path: False).run_test)
        def broken(*_args, **_kwargs):
            raise RuntimeError("boom")
        with self.assertRaises(RuntimeError):
            subject.decide("pull_request", "a" * 40, broken, lambda _path: False)

    def test_delegating_repository_configs_force_full_run(self):
        for present in subject.DELEGATING_CONFIGS:
            with self.subTest(present=present):
                decision = subject.decide(
                    "pull_request", "a" * 40, runner(), lambda path: path == present,
                )
                self.assertTrue(decision.run_test)
                self.assertIn(present, decision.reason)

    def test_diff_command_enables_nul_rename_and_copy_detection(self):
        commands = []
        base_sha = "a" * 40
        def record(command, **kwargs):
            commands.append(command)
            return runner()(command, **kwargs)
        subject.decide("pull_request", base_sha, record, lambda _path: False)
        self.assertEqual(commands[0], ["git", "rev-parse", "--verify", f"{base_sha}^{{commit}}"])
        self.assertEqual(commands[1], ["git", "merge-base", "--is-ancestor", base_sha, "HEAD"])
        self.assertEqual(commands[2][:4], ["git", "diff", "--name-status", "-z"])
        self.assertEqual(commands[2][-1], f"{base_sha}..HEAD")
        self.assertNotIn("origin/", " ".join(" ".join(command) for command in commands))
        commands_go, go_run = [], go_runner()
        def record_go(command, **kwargs):
            commands_go.append(command)
            return go_run(command, **kwargs)
        subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, record_go, lambda _p: False)
        diff_cmd = next(c for c in commands_go if c[:2] == ["git", "diff"])
        self.assertEqual((diff_cmd[:4], diff_cmd[-1]), (["git", "diff", "--name-status", "-z"], f"{BASE_OID}..{HEAD_OID}"))
        for flag in ("--find-renames", "--find-copies", "--find-copies-harder"):
            self.assertIn(flag, commands[2])
            self.assertIn(flag, diff_cmd)

    def test_workflow_keeps_json_unconditional_and_gates_other_steps(self):
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text()
        job = workflow.split("\n  test:\n", 1)[1].split("\n  go_race_node:", 1)[0]
        steps = job.split("\n      - ")[1:]
        gate = "steps.test_gate.outputs.run_test == 'true'"
        dual_gate = gate + " && needs.policy.outputs.go_only != 'true'"
        go_gate = gate + " && needs.policy.outputs.go_only == 'true'"
        self.assertIn("\n    env:\n      PYTHONSAFEPATH: '1'\n", job)
        self.assertIn("\n        with:\n          fetch-depth: 0\n", steps[0])
        self.assertIn("needs.policy.outputs.go_only == 'true' && needs.policy.outputs.head_sha", steps[0])
        self.assertEqual(
            steps[1].splitlines()[:7],
            [
                "name: Classify test relevance",
                "        id: test_gate",
                "        env:",
                "          RUBIN_TEST_RELEVANCE_BASE_SHA: ${{ github.event.pull_request.base.sha }}",
                "          GO_ONLY: ${{ needs.policy.outputs.go_only }}",
                "          INSTALLED: ${{ needs.policy.outputs.installed }}",
                "        run: |",
            ],
        )
        self.assertIn("python3 tools/ci_test_relevance.py", steps[1])
        self._verify_test_gate_step_execution(steps[1])
        self.assertTrue(steps[2].startswith("name: Strict JSON parse (tracked)\n"))
        self.assertNotIn("\n        if:", steps[1])
        self.assertNotIn("\n        if:", steps[2])
        self.assertTrue(workflow.startswith("name: ci\non:\n  push:\n    branches: [ main ]\n  pull_request:\n"))
        self.assertEqual(len(steps), 33)
        self.assertEqual(workflow.count("RUBIN_FORMAL_DEPLOY_KEY"), 4)
        self.assertEqual(workflow.count("RUBIN_SPEC_ROOT"), 2)
        trusted = gate + " && github.repository == '2tbmz9y2xt-lang/rubin-protocol' && github.actor == '2tbmz9y2xt-lang' && github.triggering_actor == '2tbmz9y2xt-lang' && (github.event_name == 'push' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.user.login == '2tbmz9y2xt-lang'))"
        self.assertEqual(steps[3].splitlines(), ["id: relay_key", f"        if: {trusted}", '        env: {RUBIN_FORMAL_DEPLOY_KEY: "${{ secrets.RUBIN_FORMAL_DEPLOY_KEY }}"}', "        run: |", '          key="$(mktemp)"; trap \'rm -f "$key"\' EXIT', "          printf '%s\\n' \"$RUBIN_FORMAL_DEPLOY_KEY\" > \"$key\"", '          test "$(ssh-keygen -y -f "$key" | awk \'{print $1, $2}\')" = \'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINvdTwflUW8AaJ7VkIOwURD5MQcmn5JCZtD3geiYFSqZ\''])
        self.assertEqual([_pinned_action(line) if line.startswith("        uses: ") else line for line in steps[4].splitlines()], ["id: relay_checkout", f"        if: {trusted}", "        uses: actions/checkout", '        with: {repository: 2tbmz9y2xt-lang/rubin-spec, ref: 991df8ea2f44b79446506bbd51ad6c8c97467a4d, path: .ci/rubin-spec, sparse-checkout: conformance/CV-P2P-CANONICAL-BLOCK-RELAY.json, sparse-checkout-cone-mode: false, ssh-key: "${{ secrets.RUBIN_FORMAL_DEPLOY_KEY }}", persist-credentials: false}'])
        self.assertEqual(steps[5].splitlines(), ["id: relay_sha256", f"        if: {trusted}", "        run: |", "          echo '1655fb765d696df6fd81a606bf8be86d09143aa7ed5379434a16d9c0c5e60576  .ci/rubin-spec/conformance/CV-P2P-CANONICAL-BLOCK-RELAY.json' | sha256sum -c -", '          echo "RUBIN_SPEC_ROOT=${GITHUB_WORKSPACE}/.ci/rubin-spec" >> "$GITHUB_ENV"'])
        self.assertIn("TestCanonicalBlockRelayFixtureRows", steps[18])
        self.assertIn("-skip '^(TestRubinConsensusCLI_RustParity_SeedRequests|FuzzRubinConsensusCLI_RustParity_(MerkleRoots|ParseTx|Sighash))$'", steps[18])
        expected_ifs = {
            "strict_json": None, "relay_key": trusted, "relay_checkout": trusted, "relay_sha256": trusted,
            "Prepare OpenSSL bundle": gate, "openssl_pq": gate, "fips_preflight": gate, "setup_go": gate,
            "mldsa_smoke": gate, "setup_node": gate, "go_fmt": gate, "conformance_go_fmt": gate,
            "go_tests": gate, "conformance_go_tests": gate, "go_vet": gate, "conformance_go_vet": gate,
            "simplicity_drift": gate, "node_parity": gate,
            **{k: dual_gate for k in ("rust_toolchain", "rust_cache_identity", "cache_cargo_registry", "cache_rust_target", "rust_fmt", "rust_tests", "rust_clippy", "rust_parity")},
            **{k: go_gate for k in ("go_cv_full", "go_cv_pv", "go_fuzz_inventory", "go_mdbx_fixture")},
        }
        observed_ifs = {}
        for step in steps[2:-1]:
            label = next((ln.strip()[4:] for ln in step.splitlines() if ln.startswith(("id: ", "        id: "))), step.splitlines()[0].split(": ", 1)[1])
            ifs = [ln.strip()[4:] for ln in step.splitlines() if ln.startswith("        if: ")]
            self.assertLessEqual(len(ifs), 1, step)
            observed_ifs[label] = ifs[0] if ifs else None
        self.assertEqual(observed_ifs, expected_ifs)
        self.assertIn("id: summary", steps[-1])
        self.assertIn("if: always()", steps[-1])
        setup_node = next(step for step in steps if "uses: actions/setup-node@" in step)
        self.assertIn("\n          package-manager-cache: false\n", setup_node)

    def _verify_test_gate_step_execution(self, step_text: str) -> None:
        script = "\n".join(ln[10:] for ln in step_text.split("        run: |\n", 1)[1].splitlines())
        src = (Path(__file__).resolve().parents[1] / "ci_test_relevance.py").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            git_run(Path(td), "init", "-q", str(repo))
            base = commit_file(repo, "tools/ci_test_relevance.py", src, "base")
            commit_file(repo, "README.md", "docs\n", "readme")
            env_base = {**os.environ, "RUNNER_TEMP": td, "GITHUB_EVENT_NAME": "pull_request", "RUBIN_TEST_RELEVANCE_BASE_SHA": base}
            out_raw, out_inst, out_bad, out_push, out_empty = (Path(td) / n for n in ("raw.out", "inst.out", "bad.out", "push.out", "empty.out"))
            p_raw = subprocess.run(["bash", "-c", script], cwd=repo, env={**env_base, "GO_ONLY": "false", "INSTALLED": "false", "GITHUB_OUTPUT": str(out_raw)}, capture_output=True, text=True, check=False)
            p_inst = subprocess.run(["bash", "-c", script], cwd=repo, env={**env_base, "GO_ONLY": "true", "INSTALLED": "true", "GITHUB_OUTPUT": str(out_inst)}, capture_output=True, text=True, check=False)
            p_bad = subprocess.run(["bash", "-c", script], cwd=repo, env={**env_base, "GO_ONLY": "false", "INSTALLED": "true", "GITHUB_OUTPUT": str(out_bad)}, capture_output=True, text=True, check=False)
            p_push = subprocess.run(["bash", "-c", script], cwd=repo, env={**env_base, "GITHUB_EVENT_NAME": "push", "GO_ONLY": "true", "INSTALLED": "true", "GITHUB_OUTPUT": str(out_push)}, capture_output=True, text=True, check=False)
            p_empty = subprocess.run(["bash", "-c", script], cwd=repo, env={**env_base, "GO_ONLY": "true", "INSTALLED": "", "GITHUB_OUTPUT": str(out_empty)}, capture_output=True, text=True, check=False)
            self.assertEqual((p_raw.returncode, out_raw.read_bytes(), p_inst.returncode, out_inst.read_bytes(), p_bad.returncode != 0, out_bad.exists(), p_push.returncode != 0, out_push.exists(), p_empty.returncode != 0, out_empty.exists()), (0, b"run_test=false\n", 0, b"run_test=true\n", True, False, True, False, True, False), p_raw.stderr + p_inst.stderr)


class TestGoRouteSelectionTests(unittest.TestCase):
    def test_go_only_and_single_companion_group_select_go_route(self):
        group1 = ("scripts/devnet-smoke.sh", "scripts/test_node_dry_run_parity.sh", "scripts/test_node_storage_lock_parity.sh", "scripts/devnet-go-two-node-full-block.sh")
        group2 = ("conformance/fixtures/CV-MEMPOOL.json", "conformance/fixtures/CHANGELOG.md", "rubin-formal/RubinFormal/Conformance/CVMempoolVectors.lean", "proof_coverage.json", "scripts/ci/run_fuzz_stage2.sh")
        base_tree = {"clients/go/go.mod": "100644", "conformance/go.mod": "100644", "clients/go/node/mempool.go": "100644", "clients/go/cmd/rubin-node/main.go": "100644", "clients/go/node/old_test.go": "100644", "clients/go/node/ren_old.go": "100644", **{p: ("100755" if p.endswith(".sh") else "100644") for p in group1 + group2}}
        inventory = "tools/tests/test_ci_formal_relevance.py"
        base_tree[inventory] = "100644"
        head_tree = {**{k: v for k, v in base_tree.items() if k not in {"clients/go/node/old_test.go", "clients/go/node/ren_old.go"}}, "conformance/helper.go": "100644", "clients/go/node/ren_new.go": "100644"}
        cases = (("pull_request", diff(("M", "clients/go/node/mempool.go"))), ("pull_request", diff(("M", "clients/go/cmd/rubin-node/main.go"))), ("pull_request", diff(("A", "conformance/helper.go"))), ("pull_request", diff(("D", "clients/go/node/old_test.go"))), ("local_candidate", diff(("M", "clients/go/node/mempool.go"))), ("pull_request", diff(("M", "clients/go/node/mempool.go"), ("M", "scripts/devnet-smoke.sh"), ("M", "scripts/test_node_dry_run_parity.sh"))), ("pull_request", diff(("M", "clients/go/node/mempool.go"), ("M", "conformance/fixtures/CV-MEMPOOL.json"), ("M", "conformance/fixtures/CHANGELOG.md"))), *(("pull_request", diff(("M", "clients/go/node/mempool.go"), ("M", p))) for p in group1 + group2), ("pull_request", diff(("R100", "clients/go/node/ren_old.go", "clients/go/node/ren_new.go"))), ("pull_request", diff(("R085", "clients/go/node/ren_old.go", "clients/go/node/ren_new.go"))), ("pull_request", diff(("C075", "clients/go/node/mempool.go", "clients/go/node/ren_new.go"))))
        cases += (("pull_request", diff(("M", "clients/go/node/mempool.go"), ("M", inventory))),)
        for event, payload in cases:
            with self.subTest(event=event, payload=payload):
                res = subject.decide_go_route(event, BASE_OID, HEAD_OID, go_runner(payload, tree_b=base_tree, tree_h=head_tree), lambda _p: False)
                self.assertEqual((res.valid, res.go_only, res.reason), (True, True, "eligible Go-only diff"))
        u = subject.decide_go_route("local_candidate", BASE_OID.upper(), HEAD_OID.upper(), go_runner(diff(("M", "clients/go/node/mempool.go")), tree_b=base_tree, tree_h=head_tree), lambda _p: False)
        self.assertEqual((u.valid, u.go_only), (True, True))

    def test_companion_only_mixed_groups_lookalikes_and_rust_rename_copy_stay_dual(self):
        tree = {"clients/go/go.mod": "100644", "conformance/go.mod": "100644", "clients/go/node/a.go": "100644", "clients/rust/src/a.rs": "100644", "scripts/devnet-smoke.sh": "100755", "proof_coverage.json": "100644", "clients/go2/x.go": "100644", "conformance2/x.go": "100644", "clients/go/x.go.bak": "100644", "clients/go/.go": "100644", "clients/go/node/.hidden.go": "100644", ".github/workflows/ci.yml": "100644"}
        cases = (("pull_request", diff(("M", "scripts/devnet-smoke.sh"))), ("pull_request", diff(("M", "proof_coverage.json"))), ("pull_request", diff(("M", "clients/go/node/a.go"), ("M", "scripts/devnet-smoke.sh"), ("M", "proof_coverage.json"))), ("pull_request", diff(("R100", "clients/rust/src/a.rs", "clients/go/node/a.go"))), ("pull_request", diff(("C100", "clients/rust/src/a.rs", "clients/go/node/a.go"))), ("pull_request", diff(("R100", "clients/go/node/a.go", "clients/rust/src/a.rs"))), ("pull_request", diff(("C100", "clients/go/node/a.go", ".github/workflows/ci.yml"))), ("pull_request", diff(("M", "clients/go/node/a.go"), ("M", ".github/workflows/ci.yml"))), ("pull_request", diff(("M", "clients/go/node/a.go"), ("M", "clients/go/go.mod"))), ("pull_request", diff(("M", "clients/go2/x.go"))), ("pull_request", diff(("M", "conformance2/x.go"))), ("pull_request", diff(("M", "clients/go/x.go.bak"))), ("pull_request", diff(("M", "clients/go/.go"))), ("pull_request", diff(("M", "clients/go/node/.hidden.go"))), ("local_candidate", diff(("M", "clients/go/node/a.go"), ("M", "clients/rust/src/a.rs"))))
        go_file, inventory = "clients/go/node/a.go", "tools/tests/test_ci_formal_relevance.py"
        tree.update(dict.fromkeys((inventory, "tools/ci_formal_relevance.py", "tools/tests/test_ci_test_relevance.py"), "100644"))
        path_sets = (
            (inventory,), (go_file, inventory, "scripts/devnet-smoke.sh"), (go_file, inventory, "proof_coverage.json"),
            (go_file, inventory, "clients/rust/src/a.rs"), (go_file, inventory, "tools/ci_formal_relevance.py"),
            (go_file, "tools/tests/test_ci_test_relevance.py"),
        )
        cases += tuple(("pull_request", diff(*(("M", path) for path in paths))) for paths in path_sets)
        for event, payload in cases:
            with self.subTest(event=event, payload=payload):
                res = subject.decide_go_route(event, BASE_OID, HEAD_OID, go_runner(payload, tree_b=tree, tree_h=tree), lambda _p: False)
                self.assertEqual((res.valid, res.go_only), (True, False))

    def test_type_change_symlink_gitlink_nested_module_and_delegating_config_stay_dual(self):
        base = {"clients/go/go.mod": "100644", "conformance/go.mod": "100644", "clients/go/node/a.go": "100644"}
        cases = (
            (diff(("T", "clients/go/node/a.go")), base, base, "type change or non-regular path in diff"), (diff(("M", "clients/go/node/a.go")), base, {**base, "clients/go/node/a.go": "120000"}, "type change or non-regular path in diff"),
            (diff(("D", "clients/go/node/a.go")), {**base, "clients/go/node/a.go": "120000"}, {k: v for k, v in base.items() if k != "clients/go/node/a.go"}, "type change or non-regular path in diff"), (diff(("A", "clients/go/sub.go")), base, {**base, "clients/go/sub.go": "160000"}, "type change or non-regular path in diff"),
            (diff(("M", "clients/go/node/a.go")), base, {**base, "clients/go/sub/go.mod": "100644"}, "nested Go module file present: clients/go/sub/go.mod"), (diff(("A", "conformance/helper.go")), base, {**base, "conformance/helper.go": "100644", "conformance/sub/go.mod": "100644"}, "nested Go module file present: conformance/sub/go.mod"),
            (diff(("M", "clients/go/node/a.go")), base, {**base, "clients/go/sub/go.work": "100644"}, "nested Go module file present: clients/go/sub/go.work"), (diff(("M", "clients/go/node/a.go")), {"clients/go/node/a.go": "100644"}, {"clients/go/node/a.go": "100644"}, "no eligible Go files changed"),
            (diff(("M", "clients/go/node/a.go")), {**base, "clients/go/go.mod": "120000"}, {**base, "clients/go/go.mod": "120000"}, "no eligible Go files changed"),
        )
        for idx, (payload, tb, th, reason) in enumerate(cases):
            with self.subTest(case=idx):
                res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(payload, tree_b=tb, tree_h=th), lambda _p: False)
                self.assertEqual((res.valid, res.go_only, res.reason), (True, False, reason))
        for cfg in subject.DELEGATING_CONFIGS:
            for src, tb, th, present in (("tree_b", {**base, cfg: "100644"}, base, lambda _p: False), ("tree_h", base, {**base, cfg: "100644"}, lambda _p: False), ("path_present", base, base, lambda p, c=cfg: p == c)):
                with self.subTest(cfg=cfg, source=src):
                    res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", "clients/go/node/a.go")), tree_b=tb, tree_h=th), present)
                    self.assertEqual((res.valid, res.go_only, res.reason), (True, False, f"delegating repository config present: {cfg}"))

    def test_invalid_proof_aborts_and_non_pr_events_stay_dual(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            res = subject.decide_go_route(event, "", "", go_runner(), lambda _p: False)
            self.assertEqual((res.valid, res.go_only), (True, False))
        empty_res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(b""), lambda _p: False)
        self.assertEqual((empty_res.valid, empty_res.go_only, empty_res.reason, empty_res.path_count), (True, False, "empty diff uses dual route", 0))
        ok_tree = tree_bytes({"clients/go/go.mod": "100644", "conformance/go.mod": "100644", "clients/go/node/a.go": "100644"})
        ls_entry, extra_ls = b"100644 blob " + b"1" * 40 + b"\tclients/go/node/a.go\0", b"100644 blob " + b"1" * 40 + b"\tclients/go/node/b.go"
        invalid_runners = (
            (go_runner(base_code=1), f"base commit does not match {BASE_OID}"), (go_runner(head_code=1), f"head commit does not match {HEAD_OID}"), (go_runner(checkout_code=1), f"checkout HEAD does not match {HEAD_OID}"), (go_runner(head_oid=BASE_OID), f"checkout HEAD does not match {HEAD_OID}"),
            (go_runner(ancestor_code=1), f"base commit {BASE_OID} is not an ancestor of {HEAD_OID}"), (go_runner(status_out=b" M clients/go/node/a.go\0"), "checkout is dirty or unreadable"), (go_runner(status_code=128, status_out=b""), "checkout is dirty or unreadable"),
            (go_runner(diff_code=1), f"git diff failed for {BASE_OID}..{HEAD_OID}"), (go_runner(b"\0"), "malformed or unknown diff status: <empty>"), (go_runner(b"M\0../escape.go\0"), "invalid diff path"), (go_runner(b"M\0clients/go/./a.go\0", tree_b={"clients/go/go.mod": "100644", "clients/go/./a.go": "100644"}, tree_h={"clients/go/go.mod": "100644", "clients/go/./a.go": "100644"}), "invalid diff path"), (go_runner(b"M\0clients/go//a.go\0", tree_b={"clients/go/go.mod": "100644", "clients/go//a.go": "100644"}, tree_h={"clients/go/go.mod": "100644", "clients/go//a.go": "100644"}), "invalid diff path"), (go_runner(b"M\0C:/clients/go/a.go\0", tree_b={"clients/go/go.mod": "100644", "C:/clients/go/a.go": "100644"}, tree_h={"clients/go/go.mod": "100644", "C:/clients/go/a.go": "100644"}), "invalid diff path"), (go_runner(b"M\0clients/go/node/a.go"), "empty or malformed diff"),
            (go_runner(b"M\0clients/go/node/a.go "), "empty or malformed diff"), (go_runner(b"M\0clients/go/node/a.go\0M\0clients/go/node/a.go"), "empty or malformed diff"), (go_runner(b"X\0clients/go/node/a.go\0"), "malformed or unknown diff status: X"),
            (go_runner(b"\xff\0clients/go/node/a.go\0"), "malformed diff status"), (go_runner(b"R100\0clients/go/node/a.go\0"), "malformed diff record"), (go_runner(b"M\0clients/go/\xff.go\0"), "malformed diff path"), (go_runner(b"M\0clients/go/node/a.go\0X\0clients/rust/src/a.rs\0"), "malformed or unknown diff status: X"),
            (go_runner(b"M\0clients/go/node/a.go\0M\0\xff\0"), "malformed diff path"), (go_runner(ls_h_code=1), f"git ls-tree failed for {HEAD_OID}"), (go_runner(diff(("A", "conformance/helper.go")), tree_h={"clients/go/go.mod": "100644", "conformance/go.mod": "100644", "conformance/helper.go": "100644"}, ls_b_code=1), f"git ls-tree failed for {BASE_OID}"),
            (go_runner(diff(("M", "clients/go/missing.go"))), "missing B tree entry: clients/go/missing.go"), (go_runner(ls_b_out=ok_tree + extra_ls), "malformed tree listing"), (go_runner(ls_h_out=ok_tree + extra_ls), "malformed tree listing"), (go_runner(ls_h_out=ok_tree + b"bad_entry\0"), "malformed tree entry"), (go_runner(ls_h_out=ok_tree + ls_entry), "malformed tree entry"),
        )
        invalid_cases = (
            (subject.decide_go_route("", BASE_OID, HEAD_OID, go_runner(), lambda _p: False), "missing or invalid event name"), (subject.decide_go_route("BAD!", BASE_OID, HEAD_OID, go_runner(), lambda _p: False), "missing or invalid event name"),
            (subject.decide_go_route("pull_request", "short", HEAD_OID, go_runner(), lambda _p: False), "missing or invalid base/head SHA"), (subject.decide_go_route("pull_request", BASE_OID, "short", go_runner(), lambda _p: False), "missing or invalid base/head SHA"), *((subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, run, lambda _p: False), reason) for run, reason in invalid_runners),
        )
        for idx, (res, reason) in enumerate(invalid_cases):
            with self.subTest(case=idx):
                self.assertEqual((res.valid, res.go_only, res.reason), (False, False, reason))

    def test_cli_unknown_option_and_missing_output_exit_codes(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(subject.main(["--unknown"]), 2)
        for env in ({"GITHUB_EVENT_NAME": "push"}, {"GITHUB_EVENT_NAME": "push", "GITHUB_OUTPUT": ""}):
            with self.subTest(env=env):
                stderr = io.StringIO()
                with mock.patch.dict(os.environ, env, clear=True), redirect_stderr(stderr):
                    rc = subject.main(["--go-route"])
                self.assertEqual((rc, "ERROR: missing GITHUB_OUTPUT" in stderr.getvalue()), (1, True))

    def test_real_git_repository_go_route_cli_end_to_end(self):
        script = Path(__file__).resolve().parents[1] / "ci_test_relevance.py"
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            git_run(repo, "init", "-q")
            commit_file(repo, "clients/go/go.mod", "module example.com/go\n", "init mod")
            base = commit_file(repo, "clients/go/node/a.go", "package node\n", "base")
            head = commit_file(repo, "clients/go/node/a.go", "package node\n// change\n", "go change")
            def run_cli(args: list[str], out: Path, **extra: str) -> subprocess.CompletedProcess[str]:
                base_env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")} if "PYTHONIOENCODING" in extra else os.environ
                return subprocess.run([sys.executable, "-s" if "PYTHONIOENCODING" in extra else "-I", str(script), *args], cwd=repo, env={**base_env, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_OUTPUT": str(out), **extra}, capture_output=True, encoding="utf-8", check=False)
            go_env = {"RUBIN_TEST_RELEVANCE_BASE_SHA": base, "RUBIN_TEST_RELEVANCE_HEAD_SHA": head}
            for tag, extra in (("ok", go_env), ("local", {**go_env, "GITHUB_EVENT_NAME": "local_candidate"})):
                out_f = Path(td) / f"{tag}.out"
                self.assertEqual((run_cli(["--go-route"], out_f, **extra).returncode, out_f.read_text(encoding="utf-8")), (0, "go_only=true\n"))
            (repo / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            out_dirty, out_mm = Path(td) / "dirty.out", Path(td) / "mm.out"
            self.assertEqual((run_cli(["--go-route"], out_dirty, **go_env).returncode, out_dirty.exists()), (1, False))
            (repo / "untracked.txt").unlink()
            git_run(repo, "checkout", "--detach", base)
            self.assertEqual((run_cli(["--go-route"], out_mm, **go_env).returncode, out_mm.exists()), (1, False))
            git_run(repo, "checkout", "--detach", head)
            out_go, docs_head, out_docs, out_bad, out_uml = Path(td) / "leg_go.out", "", Path(td) / "leg_docs.out", Path(td) / "leg_bad.out", Path(td) / "leg_uml.out"
            self.assertEqual((run_cli([], out_go, RUBIN_TEST_RELEVANCE_BASE_SHA=base).returncode, out_go.read_text(encoding="utf-8")), (0, "run_test=true\n"))
            docs_head = commit_file(repo, "docs/notes.md", "hi\n", "docs")
            self.assertEqual((run_cli([], out_docs, RUBIN_TEST_RELEVANCE_BASE_SHA=head).returncode, out_docs.read_text(encoding="utf-8"), run_cli([], out_bad, RUBIN_TEST_RELEVANCE_BASE_SHA="bad").returncode, out_bad.read_text(encoding="utf-8")), (0, "run_test=false\n", 0, "run_test=true\n"))
            commit_file(repo, "clients/go/node/ümlaut.go", "package node\n", "uml")
            p_uml = run_cli([], out_uml, RUBIN_TEST_RELEVANCE_BASE_SHA=docs_head, PYTHONIOENCODING="ascii:strict")
            self.assertEqual((p_uml.returncode, out_uml.read_text(encoding="utf-8") if out_uml.exists() else "", "UnicodeEncodeError" in p_uml.stderr), (0, "run_test=true\n", False), p_uml.stderr)
            nest_head, out_go_uml = commit_file(repo, "clients/go/ümlaut/go.mod", "module example.com/uml\n", "uml mod"), Path(td) / "go_uml.out"
            p_go_uml = run_cli(["--go-route"], out_go_uml, RUBIN_TEST_RELEVANCE_BASE_SHA=docs_head, RUBIN_TEST_RELEVANCE_HEAD_SHA=nest_head, PYTHONIOENCODING="ascii:strict")
            p_err_out = run_cli(["--go-route"], Path(td) / "ümlaut_missing" / "out", RUBIN_TEST_RELEVANCE_BASE_SHA=docs_head, RUBIN_TEST_RELEVANCE_HEAD_SHA=nest_head, PYTHONIOENCODING="ascii:strict")
            p_bad_arg = run_cli(["--ümlaut"], Path(td) / "unused.out", PYTHONIOENCODING="ascii:strict")
            self.assertEqual((p_go_uml.returncode, out_go_uml.read_text(encoding="utf-8") if out_go_uml.exists() else "", "nested Go module file present:" in p_go_uml.stdout, "UnicodeEncodeError" in p_go_uml.stderr, p_err_out.returncode, "cannot write output" in p_err_out.stderr, "UnicodeEncodeError" in p_err_out.stderr, p_bad_arg.returncode, "unrecognized arguments" in p_bad_arg.stderr, "UnicodeEncodeError" in p_bad_arg.stderr), (0, "go_only=false\n", True, False, 1, True, False, 2, True, False), p_go_uml.stderr)
            git_run(repo, "checkout", "--detach", head)
            rev_head, out_rev = commit_file(repo, "clients/go/node/a.go", "package node\n", "revert"), Path(td) / "rev.out"
            p_rev = run_cli(["--go-route"], out_rev, RUBIN_TEST_RELEVANCE_BASE_SHA=base, RUBIN_TEST_RELEVANCE_HEAD_SHA=rev_head)
            self.assertEqual((rev_head != base, p_rev.returncode, out_rev.read_text(encoding="utf-8") if out_rev.exists() else "", "empty diff uses dual route" in p_rev.stdout), (True, 0, "go_only=false\n", True), p_rev.stderr)

    def test_real_git_rename_from_rust_emits_dual(self):
        script = Path(__file__).resolve().parents[1] / "ci_test_relevance.py"
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            git_run(repo, "init", "-q")
            commit_file(repo, "clients/go/go.mod", "module example.com/go\n", "mod")
            rust_src = "pub fn stable_rust_helper() -> u64 { 0x1234_5678 }\n"
            base = commit_file(repo, "clients/rust/src/a.rs", rust_src, "rust")
            copy_head, out_copy = commit_file(repo, "clients/go/node/copied.go", rust_src, "copy rust to go"), Path(td) / "copy.out"
            env_base = {**os.environ, "GITHUB_EVENT_NAME": "pull_request", "RUBIN_TEST_RELEVANCE_BASE_SHA": base}
            p_copy = subprocess.run([sys.executable, "-I", str(script), "--go-route"], cwd=repo, env={**env_base, "RUBIN_TEST_RELEVANCE_HEAD_SHA": copy_head, "GITHUB_OUTPUT": str(out_copy)}, capture_output=True, text=True, check=False)
            git_run(repo, "checkout", "--detach", base)
            (repo / "clients/go/node").mkdir(parents=True, exist_ok=True)
            git_run(repo, "mv", "clients/rust/src/a.rs", "clients/go/node/a.go")
            git_run(repo, "commit", "-m", "rename rust to go")
            head, out_file = git_run(repo, "rev-parse", "HEAD"), Path(td) / "rename.out"
            p_ren = subprocess.run([sys.executable, "-I", str(script), "--go-route"], cwd=repo, env={**env_base, "RUBIN_TEST_RELEVANCE_HEAD_SHA": head, "GITHUB_OUTPUT": str(out_file)}, capture_output=True, text=True, check=False)
            self.assertEqual((p_copy.returncode, out_copy.read_text(encoding="utf-8") if out_copy.exists() else "", p_ren.returncode, out_file.read_text(encoding="utf-8") if out_file.exists() else ""), (0, "go_only=false\n", 0, "go_only=false\n"), p_copy.stderr + p_ren.stderr)
            with redirect_stdout(io.StringIO()):
                self.assertTrue(subject.decide("pull_request", base, runner(b"invalid"), lambda _p: False).run_test)

    def test_incomplete_rename_or_copy_detection_selects_dual(self):
        warnings = (b"warning: inexact rename detection skipped.\n", b"warning: skipped due to too many files.\n", b"warning: set diff.renameLimit higher.\n", b"warning: copy detection skipped.\n")
        for warn in warnings:
            with self.subTest(warn=warn):
                res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff_stderr=warn), lambda _p: False)
                self.assertEqual((res.valid, res.go_only, res.reason), (True, False, "incomplete rename/copy detection uses dual route"))
        err_res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff_code=1, diff_stderr=warnings[0]), lambda _p: False)
        self.assertEqual((err_res.valid, err_res.go_only), (False, False))
        ok_res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff_stderr=b"warning: CRLF will be replaced by LF in clients/go/node/a.go.\n"), lambda _p: False)
        self.assertEqual((ok_res.valid, ok_res.go_only, ok_res.reason, ok_res.path_count), (True, True, "eligible Go-only diff", 2))
        script = Path(__file__).resolve().parents[1] / "ci_test_relevance.py"
        with tempfile.TemporaryDirectory() as td:
            repo, out_lim, out_ok = Path(td) / "repo", Path(td) / "lim.out", Path(td) / "ok.out"
            git_run(Path(td), "init", "-q", str(repo))
            commit_file(repo, "clients/go/go.mod", "module example.com/go\n", "mod")
            for idx in (1, 2, 3):
                base = commit_file(repo, f"clients/go/node/d{idx}.go", f"package node\nfunc d{idx}() int {{ return {idx * 111111} }}\n", f"d{idx}")
            git_run(repo, "rm", "clients/go/node/d1.go", "clients/go/node/d2.go", "clients/go/node/d3.go")
            (repo / "clients/go/node").mkdir(parents=True, exist_ok=True)
            for idx in (1, 2, 3):
                (repo / "clients/go/node" / f"n{idx}.go").write_text(f"package node\nfunc n{idx}() int {{ return {idx * 111111 + 1} }}\n", encoding="utf-8")
            git_run(repo, "add", "clients/go/node/n1.go", "clients/go/node/n2.go", "clients/go/node/n3.go")
            git_run(repo, "commit", "-m", "replace three go files")
            env = {**os.environ, "GITHUB_EVENT_NAME": "pull_request", "RUBIN_TEST_RELEVANCE_BASE_SHA": base, "RUBIN_TEST_RELEVANCE_HEAD_SHA": git_run(repo, "rev-parse", "HEAD")}
            git_run(repo, "config", "diff.renameLimit", "1")
            p_lim = subprocess.run([sys.executable, "-I", str(script), "--go-route"], cwd=repo, env={**env, "GITHUB_OUTPUT": str(out_lim)}, capture_output=True, text=True, check=False)
            git_run(repo, "config", "diff.renameLimit", "100")
            p_ok = subprocess.run([sys.executable, "-I", str(script), "--go-route"], cwd=repo, env={**env, "GITHUB_OUTPUT": str(out_ok)}, capture_output=True, text=True, check=False)
            self.assertEqual((p_lim.returncode, out_lim.read_text(encoding="utf-8") if out_lim.exists() else "", "incomplete rename/copy detection uses dual route" in p_lim.stdout, p_ok.returncode, out_ok.read_text(encoding="utf-8") if out_ok.exists() else ""), (0, "go_only=false\n", True, 0, "go_only=true\n"), p_lim.stderr + p_ok.stderr)

    def _assert_genesis_route(self, payload: bytes, *, go_only: bool, endpoints: int, tree_b: dict[str, str], tree_h: dict[str, str] | None = None, reason: str | None = None) -> None:
        th = tree_b if tree_h is None else tree_h
        for event in ("pull_request", "local_candidate"):
            res = subject.decide_go_route(event, BASE_OID, HEAD_OID, go_runner(payload, tree_b=tree_b, tree_h=th), lambda _p: False)
            self.assertTrue(res.valid, f"expected valid decision on {event}: {res}")
            self.assertEqual(res.go_only, go_only, f"unexpected route on {event}: {res}")
            self.assertEqual(res.path_count, endpoints, f"unexpected endpoint count on {event}: {res}")
            if reason is not None:
                self.assertEqual(res.reason, reason, f"unexpected reason on {event}: {res}")

    def test_genesis_pair(self):
        tree = _genesis_tree()
        pair = diff(("M", GENESIS_G), ("M", GENESIS_J))
        first = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(pair, tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(first.valid)
        self.assertTrue(first.go_only)
        self.assertEqual(first.path_count, 4)
        self._assert_genesis_route(pair, go_only=True, endpoints=4, tree_b=tree)
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V)), go_only=True, endpoints=6, tree_b=tree)
        self._assert_genesis_route(diff(("M", GENESIS_G)), go_only=True, endpoints=2, tree_b=tree)

    def _check_genesis_extra_go_addition(self) -> None:
        script = Path(__file__).resolve().parents[1] / "ci_test_relevance.py"
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            git_run(Path(td), "init", "-q", str(repo))
            commit_file(repo, "clients/go/go.mod", "module example.com/go\n", "mod")
            commit_file(repo, "conformance/go.mod", "module example.com/conf\n", "cmod")
            commit_file(repo, GENESIS_G, "package node\n", "g0")
            base = commit_file(repo, GENESIS_J, '{"version":0}\n', "j0")
            commit_file(repo, GENESIS_G, "package node\n// g1\n", "g1")
            commit_file(repo, GENESIS_J, '{"version":1}\n', "j1")
            head = commit_file(repo, "clients/go/node/extra.go", "package node\n\nconst additionalRouteInput = 1\n", "extra")
            for event in ("pull_request", "local_candidate"):
                res = subject.decide_go_route(event, base, head, lambda cmd, **kw: subprocess.run(cmd, cwd=repo, **kw), lambda p: (repo / p).exists())
                self.assertEqual((res.valid, res.go_only, res.path_count), (True, True, 5), f"{event}: {res}")
                out_f = Path(td) / f"{event}.out"
                proc = subprocess.run([sys.executable, "-I", str(script), "--go-route"], cwd=repo, env={**os.environ, "GITHUB_EVENT_NAME": event, "RUBIN_TEST_RELEVANCE_BASE_SHA": base, "RUBIN_TEST_RELEVANCE_HEAD_SHA": head, "GITHUB_OUTPUT": str(out_f)}, capture_output=True, text=True, check=False)
                self.assertEqual((proc.returncode, out_f.read_bytes()), (0, b"go_only=true\n"), proc.stderr)

    def test_genesis_generator(self):
        tree = _genesis_tree()
        gen_payload = diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("M", "tools/gen_cv_da_integrity.py"))
        first = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(gen_payload, tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(first.valid)
        self.assertTrue(first.go_only)
        self.assertEqual(first.path_count, 8)
        self.assertEqual((len(EXPECTED_GENESIS_C), len(set(EXPECTED_GENESIS_C))), (64, 64))
        for member in EXPECTED_GENESIS_C:
            if member in {GENESIS_J, GENESIS_V}:
                continue
            with self.subTest(member=member):
                self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("M", member)), go_only=True, endpoints=8, tree_b=tree)
        for pair in ((GENESIS_D[0], GENESIS_D[1]), (GENESIS_D[0], GENESIS_D[2]), (GENESIS_D[1], GENESIS_D[2])):
            self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("M", pair[0]), ("M", pair[1])), go_only=True, endpoints=10, tree_b=tree)
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), *(("M", p) for p in GENESIS_D)), go_only=True, endpoints=12, tree_b=tree)
        full_records = (("M", GENESIS_G), ("M", GENESIS_K), *(("M", p) for p in EXPECTED_GENESIS_C))
        self._assert_genesis_route(diff(*full_records), go_only=True, endpoints=132, tree_b=tree)
        devnetcv_payload = diff(*full_records, ("M", "conformance/devnetcv/devnetcv.go"))
        self._assert_genesis_route(devnetcv_payload, go_only=True, endpoints=134, tree_b=tree)
        self._assert_genesis_route(devnetcv_payload, go_only=False, endpoints=134, tree_b=tree, tree_h=_without_path(tree, "conformance/go.mod"), reason="paths outside eligible Go route domain")
        self._check_genesis_extra_go_addition()

    def test_genesis_other_go(self):
        tree = _genesis_tree()
        res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_K), ("M", GENESIS_J), ("M", GENESIS_V)), tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(res.valid)
        self.assertFalse(res.go_only)
        self.assertEqual(res.path_count, 6)
        self.assertEqual(res.reason, "paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_K), ("M", GENESIS_J), ("M", GENESIS_V)), go_only=False, endpoints=6, tree_b=tree, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_J), ("M", GENESIS_V)), go_only=False, endpoints=4, tree_b=tree, reason="no eligible Go files changed")

    def test_genesis_missing_fixture(self):
        tree = _genesis_tree()
        res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G), ("M", GENESIS_V)), tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(res.valid)
        self.assertFalse(res.go_only)
        self.assertEqual(res.path_count, 4)
        self.assertEqual(res.reason, "paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_V)), go_only=False, endpoints=4, tree_b=tree, reason="paths outside eligible Go route domain")

    def test_genesis_missing_vector(self):
        tree = _genesis_tree()
        payload = diff(("M", GENESIS_G), ("M", GENESIS_K), ("M", GENESIS_J), ("M", "tools/gen_cv_da_integrity.py"))
        res = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(payload, tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(res.valid)
        self.assertFalse(res.go_only)
        self.assertEqual(res.path_count, 8)
        self.assertEqual(res.reason, "paths outside eligible Go route domain")
        self._assert_genesis_route(payload, go_only=False, endpoints=8, tree_b=tree, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), *(("M", p) for p in GENESIS_D)), go_only=False, endpoints=10, tree_b=tree, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", "conformance/fixtures/CHANGELOG.md")), go_only=False, endpoints=6, tree_b=tree, reason="paths outside eligible Go route domain")

    def test_genesis_mixed_fixtures(self):
        extras = (
            "conformance/fixtures/CV-MEMPOOL.json", "scripts/devnet-smoke.sh", "scripts/devnet-rpc-parity-smoke.sh",
            "scripts/test_node_dry_run_parity.sh", "scripts/test_node_storage_lock_parity.sh", "scripts/tests/go_ci_env_test.sh",
            "tools/tests/test_ci_formal_relevance.py", "tools/ci_formal_relevance.py", "tools/ci_test_relevance.py",
            ".github/workflows/ci.yml", "conformance/fixtures/CV-DEVNET-GENESIS-extra.json", "conformance/fixtures/devnet/devnet-vault-create-02.json",
        )
        tree = _genesis_tree(*extras)
        first = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("M", extras[0])), tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(first.valid)
        self.assertFalse(first.go_only)
        self.assertEqual(first.path_count, 8)
        self.assertEqual(first.reason, "paths outside eligible Go route domain")
        for path in extras:
            with self.subTest(extra=path):
                self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("M", path)), go_only=False, endpoints=8, tree_b=tree, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", "conformance/fixtures/CV-MEMPOOL.json")), go_only=True, endpoints=4, tree_b=tree)

    def test_genesis_deleted_fixture(self):
        tree = _genesis_tree()
        tree_no_j = _without_path(tree, GENESIS_J)
        first = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G), ("D", GENESIS_J)), tree_b=tree, tree_h=tree_no_j), lambda _p: False)
        self.assertTrue(first.valid)
        self.assertFalse(first.go_only)
        self.assertEqual(first.path_count, 3)
        self.assertEqual(first.reason, "paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("D", GENESIS_J)), go_only=False, endpoints=3, tree_b=tree, tree_h=tree_no_j, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("D", GENESIS_V)), go_only=False, endpoints=5, tree_b=tree, tree_h=_without_path(tree, GENESIS_V), reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("A", "conformance/MATRIX.md")), go_only=False, endpoints=7, tree_b=_without_path(tree, "conformance/MATRIX.md"), tree_h=tree, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("R100", GENESIS_J, GENESIS_V)), go_only=False, endpoints=4, tree_b=_without_path(tree, GENESIS_V), tree_h=tree_no_j, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("A", GENESIS_G), ("M", GENESIS_K), ("M", GENESIS_J), ("M", GENESIS_V)), go_only=False, endpoints=7, tree_b=_without_path(tree, GENESIS_G), tree_h=tree, reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("D", GENESIS_G), ("M", GENESIS_K), ("M", GENESIS_J), ("M", GENESIS_V)), go_only=False, endpoints=7, tree_b=tree, tree_h=_without_path(tree, GENESIS_G), reason="paths outside eligible Go route domain")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("T", GENESIS_J)), go_only=False, endpoints=4, tree_b=tree, tree_h={**tree, GENESIS_J: "120000"}, reason="type change or non-regular path in diff")
        self._assert_genesis_route(diff(("M", GENESIS_G), ("M", GENESIS_J), ("A", "go.work")), go_only=False, endpoints=5, tree_b=tree, tree_h={**tree, "go.work": "100644"}, reason="delegating repository config present: go.work")
        inc = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G), ("M", GENESIS_J)), tree_b=tree, tree_h=tree, diff_stderr=b"warning: copy detection skipped.\n"), lambda _p: False)
        self.assertEqual((inc.valid, inc.go_only, inc.reason), (True, False, "incomplete rename/copy detection uses dual route"))
        trunc = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G), ("M", GENESIS_J))[:-1], tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertEqual((trunc.valid, trunc.go_only, trunc.path_count, trunc.reason), (False, False, 0, "empty or malformed diff"))

    def test_genesis_rust_endpoint(self):
        tree = _genesis_tree("clients/rust/Cargo.toml")
        payload = diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("M", "clients/rust/Cargo.toml"))
        first = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(payload, tree_b=tree, tree_h=tree), lambda _p: False)
        self.assertTrue(first.valid)
        self.assertFalse(first.go_only)
        self.assertEqual(first.path_count, 8)
        self.assertEqual(first.reason, "paths outside eligible Go route domain")
        self._assert_genesis_route(payload, go_only=False, endpoints=8, tree_b=tree, reason="paths outside eligible Go route domain")
        copy_payload = diff(("M", GENESIS_G), ("M", GENESIS_J), ("M", GENESIS_V), ("C100", "clients/rust/Cargo.toml", "clients/go/copy.go"))
        self._assert_genesis_route(copy_payload, go_only=False, endpoints=8, tree_b=tree, tree_h={**tree, "clients/go/copy.go": "100644"}, reason="paths outside eligible Go route domain")

    def _check_main_push_unit_boundaries(self, tree: dict[str, str], j0_ent: dict[str, tuple[int, bytes]], j1_ent: dict[str, tuple[int, bytes]]) -> None:
        rm_payload = diff(("M", "README.md"))
        ok_run = go_runner(rm_payload, tree_b=tree, tree_h=tree, entry_b=j1_ent, entry_h=j1_ent)
        for ev, repo, ref in (("pull_request", subject.CANONICAL_REPO, subject.MAIN_REF), ("push", "fork/rubin-protocol", subject.MAIN_REF), ("push", subject.CANONICAL_REPO, "refs/heads/topic")):
            res_ev = subject.decide_main_push_route(ev, repo, ref, BASE_OID, HEAD_OID, HEAD_OID, "false", "false", "false", ok_run, lambda _p: False)
            self.assertEqual((res_ev.valid, res_ev.go_only, res_ev.reason), (False, False, "main push route requires canonical refs/heads/main push event"), f"{ev}:{repo}:{ref}")
        bad_flags = ("", "null", '"false"', "0", "true", "NaN", "1e309", '{"a":1,"a":2}')
        for pos, label in enumerate(("created", "deleted", "forced")):
            for bad_flag in bad_flags:
                flags = ["false", "false", "false"]
                flags[pos] = bad_flag
                res_f = subject.decide_main_push_route("push", subject.CANONICAL_REPO, subject.MAIN_REF, BASE_OID, HEAD_OID, HEAD_OID, flags[0], flags[1], flags[2], ok_run, lambda _p: False)
                self.assertEqual((res_f.valid, res_f.go_only, res_f.reason), (False, False, f"push flag {label} must be JSON false"), f"{label}:{bad_flag}")
        id_cases = (
            (subject.ZERO_OID, HEAD_OID, HEAD_OID, HEAD_OID),
            (BASE_OID, subject.ZERO_OID, subject.ZERO_OID, subject.ZERO_OID),
            (HEAD_OID, HEAD_OID, HEAD_OID, HEAD_OID),
            (BASE_OID, HEAD_OID, BASE_OID, HEAD_OID),
        )
        for before_s, after_s, ev_s, co_oid in id_cases:
            run_id = go_runner(rm_payload, tree_b=tree, tree_h=tree, head_oid=co_oid, entry_b=j1_ent, entry_h=j1_ent)
            res_id = subject.decide_main_push_route("push", subject.CANONICAL_REPO, subject.MAIN_REF, before_s, after_s, ev_s, "false", "false", "false", run_id, lambda _p: False)
            self.assertEqual((res_id.valid, res_id.go_only, res_id.reason), (False, False, "invalid push commit identity"))
        bad_push_cases = (
            ("short", ok_run, "missing or invalid push event SHA"),
            (HEAD_OID, go_runner(rm_payload, tree_b=tree, tree_h=tree, status_out=b" M README.md\0", entry_b=j1_ent, entry_h=j1_ent), "checkout is dirty or unreadable"),
            (HEAD_OID, go_runner(rm_payload, tree_b=tree, tree_h=tree, ancestor_code=1, entry_b=j1_ent, entry_h=j1_ent), f"base commit {BASE_OID} is not an ancestor of {HEAD_OID}"),
            (HEAD_OID, go_runner(rm_payload, tree_b=tree, tree_h=tree, diff_code=1, entry_b=j1_ent, entry_h=j1_ent), f"git diff failed for {BASE_OID}..{HEAD_OID}"),
            (HEAD_OID, go_runner(rm_payload, tree_b=tree, tree_h=tree, entry_b=j1_ent, entry_h=j0_ent), "main push head genesis fixture mismatch"),
            (HEAD_OID, go_runner(rm_payload, tree_b=tree, tree_h=tree, entry_b={**j1_ent, GENESIS_J: (0, b"")}, entry_h=j1_ent), "unrecognized base genesis fixture for main push"),
        )
        for ev_s, run_c, want_reason in bad_push_cases:
            res_c = subject.decide_main_push_route("push", subject.CANONICAL_REPO, subject.MAIN_REF, BASE_OID, HEAD_OID, ev_s, "false", "false", "false", run_c, lambda _p: False)
            self.assertEqual((res_c.valid, res_c.go_only, res_c.reason), (False, False, want_reason))
        ok_push = subject.decide_main_push_route("push", subject.CANONICAL_REPO, subject.MAIN_REF, BASE_OID, HEAD_OID, HEAD_OID, "false", "false", "false", ok_run, lambda _p: False)
        self.assertEqual((ok_push.valid, ok_push.go_only, ok_push.path_count), (True, True, 2))

    def _check_fips_unit_boundaries(self, j0_ent: dict[str, tuple[int, bytes]], j1_ent: dict[str, tuple[int, bytes]]) -> None:
        fips_j0 = subject.decide_fips_route("schedule", subject.CANONICAL_REPO, subject.MAIN_REF, HEAD_OID, go_runner(entry_h=j0_ent))
        fips_j1 = subject.decide_fips_route("workflow_dispatch", subject.CANONICAL_REPO, subject.MAIN_REF, HEAD_OID, go_runner(entry_h=j1_ent))
        self.assertEqual(((fips_j0.valid, fips_j0.go_only), (fips_j1.valid, fips_j1.go_only)), ((True, False), (True, True)))
        bad_ev_cases = (
            ("pull_request", subject.CANONICAL_REPO, subject.MAIN_REF),
            ("schedule", "fork/rubin-protocol", subject.MAIN_REF),
            ("workflow_dispatch", subject.CANONICAL_REPO, "refs/heads/topic"),
        )
        for ev, repo, ref in bad_ev_cases:
            res_ev = subject.decide_fips_route(ev, repo, ref, HEAD_OID, go_runner(entry_h=j1_ent))
            self.assertEqual((res_ev.valid, res_ev.go_only, res_ev.reason), (False, False, "nightly route requires canonical refs/heads/main schedule or workflow_dispatch"), f"{ev}:{repo}:{ref}")
        for bad_sha, co_oid in ((subject.ZERO_OID, subject.ZERO_OID), ("short", HEAD_OID)):
            res_s = subject.decide_fips_route("schedule", subject.CANONICAL_REPO, subject.MAIN_REF, bad_sha, go_runner(head_oid=co_oid, entry_h=j1_ent))
            self.assertEqual((res_s.valid, res_s.go_only, res_s.reason), (False, False, "missing or invalid nightly event SHA"), bad_sha)
        bad_run_cases = (
            (go_runner(status_out=b" M README.md\0", entry_h=j1_ent), "checkout is dirty or unreadable"),
            (go_runner(status_code=128, entry_h=j1_ent), "checkout is dirty or unreadable"),
            (go_runner(head_oid=BASE_OID, entry_h=j1_ent), f"nightly checkout HEAD does not match {HEAD_OID}"),
            (go_runner(head_code=1, entry_h=j1_ent), f"nightly checkout HEAD does not match {HEAD_OID}"),
            (go_runner(checkout_code=1, entry_h=j1_ent), f"nightly checkout HEAD does not match {HEAD_OID}"),
            (go_runner(entry_h={GENESIS_J: (128, b"")}), f"git ls-tree failed for {HEAD_OID}:{GENESIS_J}"),
            (go_runner(entry_h={GENESIS_J: (0, b"")}), "unrecognized nightly genesis fixture"),
            (go_runner(entry_h={**j1_ent, "clients/rust": (128, b"")}), f"git ls-tree failed for {HEAD_OID}:clients/rust"),
            (go_runner(entry_h={**j1_ent, "clients/rust": (0, ls_entry_bytes("040000", "blob", PIN_R, "clients/rust"))}), "installed nightly Rust tree mismatch"),
        )
        for run_f, want_reason in bad_run_cases:
            res_f = subject.decide_fips_route("schedule", subject.CANONICAL_REPO, subject.MAIN_REF, HEAD_OID, run_f)
            self.assertEqual((res_f.valid, res_f.go_only, res_f.reason), (False, False, want_reason))

    def test_installed_lookup_push_and_fips_unit_boundaries(self):
        tree = _genesis_tree("README.md")
        j1_ent = {GENESIS_J: (0, ls_entry_bytes("100644", "blob", PIN_J1, GENESIS_J)), "clients/rust": (0, ls_entry_bytes("040000", "tree", PIN_R, "clients/rust"))}
        j0_ent = {GENESIS_J: (0, ls_entry_bytes("100644", "blob", PIN_J0, GENESIS_J)), "clients/rust": (0, ls_entry_bytes("040000", "tree", PIN_R, "clients/rust"))}
        fail_j = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G)), tree_b=tree, tree_h=tree, entry_b={GENESIS_J: (128, b"")}, entry_h=j1_ent), lambda _p: False)
        self.assertEqual((fail_j.valid, fail_j.go_only), (False, False))
        good_entry = ls_entry_bytes("100644", "blob", PIN_J1, GENESIS_J)
        for bad_raw in (good_entry[:-1], good_entry + good_entry, b"bad_entry\0", ls_entry_bytes("100644", "blob", PIN_J1, "README.md")):
            bad_j = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G)), tree_b=tree, tree_h=tree, entry_b={GENESIS_J: (0, bad_raw)}, entry_h=j1_ent), lambda _p: False)
            self.assertEqual((bad_j.valid, bad_j.go_only, bad_j.reason), (False, False, f"malformed tree entry for {BASE_OID}:{GENESIS_J}"))
        ok_pre = subject.decide_go_route("pull_request", BASE_OID, HEAD_OID, go_runner(diff(("M", GENESIS_G)), tree_b=tree, tree_h=tree, entry_b={}, entry_h={}), lambda _p: False)
        self.assertEqual((ok_pre.valid, ok_pre.go_only, ok_pre.path_count), (True, True, 2))
        self._check_main_push_unit_boundaries(tree, j0_ent, j1_ent)
        self._check_fips_unit_boundaries(j0_ent, j1_ent)


if __name__ == "__main__":
    unittest.main()
