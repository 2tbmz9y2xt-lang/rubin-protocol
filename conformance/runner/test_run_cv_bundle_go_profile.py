import hashlib
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from unittest import mock

if __package__:
    from . import run_cv_bundle as runner
else:
    import run_cv_bundle as runner

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER_SCRIPT = pathlib.Path(__file__).resolve().parent / "run_cv_bundle.py"

FULL_INVENTORY_SHA256 = "e8924500adaa5ba943443e7cc231f80048f778a911e998b5a5c17ab1a59ffbed"
FILTERED_MEMPOOL_SHA256 = "47c24434a00edf6d7ad907f3158633f1b03e03d6213f537d1e76d681da4f18fa"
PV_INVENTORY_SHA256 = "aaa277b43a4ec9d47e9957fd3a911ec5fd0e96d724c23c6c0cc5434c5d0ea24e"
PV_GATES = ("CV-PV-CACHE", "CV-PV-CURSOR", "CV-PV-DA", "CV-PV-DAG", "CV-PV-ERR", "CV-PV-MIXED", "CV-PV-STRESS")
GENESIS_DIGEST = "8b172fb3a5e70b56de9ae78ce750c04eccbc4dd8b3be55751252e5a1b4f2e752"
DEVNET_CHAIN_01_DIGEST = "a26ade4263f7659ef250d13c05a05137c61e223d1fdd585d0c70a5165a94bb5e"
RELAY_02_ID = "CV-MEMPOOL-RELAY-METADATA-02-ROLLING-FLOOR-UNAVAILABLE-READONLY"
RELAY_04_ID = "CV-MEMPOOL-RELAY-METADATA-04-MALFORMED-PARSE-FIRST-READONLY"
RELAY_05_ID = "CV-MEMPOOL-RELAY-METADATA-05-SIMPLICITY-CREATE-PREACTIVE-REJECTED"
_HAS_INT_DIGIT_LIMIT = hasattr(sys, "get_int_max_str_digits") and hasattr(sys, "set_int_max_str_digits")


def _repo_fixtures_by_gate():
    return {item.data["gate"]: item for item in runner.load_go_fixtures()}


def _find_vector(loaded_fixture, vid):
    for item in loaded_fixture.data["vectors"]:
        if item.get("id") == vid:
            return deepcopy(item)
    raise KeyError(f"vector not found: {vid}")


def _vectors_by_id(loaded_fixture):
    vectors = loaded_fixture.data["vectors"]
    out = {str(x.get("id", "")): x for x in vectors if isinstance(x, dict)}
    out["__fixture_profiles__"] = loaded_fixture.data.get("profiles", {})
    return out


def _write_stub_script(tmp_dir, name, body):
    path = pathlib.Path(tmp_dir) / name
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _run_single_go_vector(loaded_fixture, vid, resp):
    gate, vector = loaded_fixture.data["gate"], _find_vector(loaded_fixture, vid)
    dispatched, completed, seen_reqs = [], [], []
    ctx = runner.GoRunContext(loaded_fixture.filename, loaded_fixture.sha256, dispatched, completed)
    def fake_call_tool(_tool_path, req):
        seen_reqs.append(deepcopy(req))
        return deepcopy(resp)
    with mock.patch.object(runner, "call_tool", side_effect=fake_call_tool):
        problems, skipped = runner.normalize_validation_result(runner.validate_vector(gate, vector, pathlib.Path("go-cli"), None, _vectors_by_id(loaded_fixture), go_only=True, go_context=ctx))
    return problems, skipped, dispatched, completed, seen_reqs


def _zero_envelope(extra):
    out = {"ok": True, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
    out.update(extra)
    return out


def _assert_problem(case, problems, needle):
    for item in problems:
        if needle in item:
            return
    case.fail(f"expected {needle!r} in {problems!r}")


def _capture_strict_utf8_main(argv, fixtures_dir, call_resp=None, encoding="utf-8", build_side_effect=None):
    raw_buf = io.BytesIO()
    stream = io.TextIOWrapper(raw_buf, encoding=encoding, errors="strict")
    build_kw = {"side_effect": build_side_effect} if build_side_effect is not None else ({"return_value": pathlib.Path("go-cli")} if call_resp is not None else {})
    with mock.patch.object(runner, "FIXTURES_DIR", fixtures_dir), mock.patch.object(runner, "build_go_tool", **build_kw) as build_fn, mock.patch.object(runner, "call_tool", return_value=call_resp), mock.patch("sys.stdout", stream):
        rc = runner.main(argv)
        stream.flush()
        stream.detach()
    return rc, raw_buf.getvalue().decode(encoding), build_fn


def _make_mempool_tool_spy(trace):
    def spy(_tool_path, req):
        resp = _mempool_fake_call_tool(req)
        trace.append((json.dumps(req, sort_keys=True), json.dumps(resp, sort_keys=True)))
        return resp
    return spy


def _override_relay_02_required_fee(orig_resolve):
    def controlled(gate, v, source_file, source_sha256):
        exp, probs = orig_resolve(gate, v, source_file, source_sha256)
        if exp is None or v.get("id") != RELAY_02_ID:
            return exp, probs
        updated = tuple(runner.GoFieldSpec(f.key, f.kind, 15659, f.presence, f.alias_key, f.not_equal) if f.key == "required_fee" else f for f in exp.fields)
        return runner.GoExpectation(exp.ok, exp.err, updated, exp.allow_diagnostics), probs
    return controlled


def _relay_04_valid_resp():
    return {"ok": False, "err": "TX_ERR_PARSE", "policy_entrypoint": "mempool_relay_metadata", "mutation_checked": True, "mutated": False, "pool_len_before": 0, "pool_len_after": 0, "duplicate_conflict_capacity_checked": False, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}


def _sub_u128_01_valid_resp():
    return _zero_envelope({"sum_fees": "18446744073709551616", "utxo_count": 2, "already_generated": "0", "already_generated_n1": "4673004150", "digest": "748809b8d830a69d8c3b3a07e164d2c4c6f8dccfc3c89a333e02b3d62a8682cc"})


def _mempool_stub_responses():
    return {
        ("da_fee_floor_policy", 419): _zero_envelope({"admit": True, "admit_class": "accepted", "da_bytes": 0, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "relay", "fee": "419", "relay_fee_floor": 418, "required_fee": 418, "weight": 418}),
        ("da_fee_floor_policy", 3383): _zero_envelope({"admit_class": "unavailable", "da_bytes": 10, "da_fee_floor": 10, "da_required_fee": 10, "da_surcharge": 0, "dominant_floor": "relay", "fee": "3383", "reject_reason": "MEMPOOL_FEE_BELOW_ROLLING_MINIMUM", "relay_fee_floor": 3384, "required_fee": 3384, "weight": 1128}),
        ("da_fee_floor_policy", 1999): _zero_envelope({"admit_class": "rejected", "da_bytes": 10, "da_fee_floor": 2000, "da_required_fee": 2000, "da_surcharge": 0, "dominant_floor": "da", "fee": "1999", "reject_reason": "DA_FEE_BELOW_STAGE_C_FLOOR", "relay_fee_floor": 1128, "required_fee": 2000, "weight": 1128}),
        ("da_fee_floor_policy", 2000): _zero_envelope({"admit": True, "admit_class": "accepted", "da_bytes": 10, "da_fee_floor": 2000, "da_required_fee": 2000, "da_surcharge": 0, "dominant_floor": "da", "fee": "2000", "relay_fee_floor": 1128, "required_fee": 2000, "weight": 1128}),
        ("da_fee_floor_policy", 1127): _zero_envelope({"admit_class": "unavailable", "da_bytes": 10, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "relay", "fee": "1127", "reject_reason": "MEMPOOL_FEE_BELOW_ROLLING_MINIMUM", "relay_fee_floor": 1128, "required_fee": 1128, "weight": 1128}),
    }


def _relay_metadata_stub_resp(req):
    if req.get("current_mempool_min_fee_rate") == 999:
        return _relay_04_valid_resp()
    common = {"policy_entrypoint": "mempool_relay_metadata", "mutation_checked": True, "mutated": False, "pool_len_before": 0, "pool_len_after": 0, "duplicate_conflict_capacity_checked": False}
    if req.get("current_mempool_min_fee_rate") == 2:
        return _zero_envelope({**common, "admit_class": "unavailable", "da_bytes": 0, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "relay", "fee": "10000", "reject_reason": "MEMPOOL_FEE_BELOW_ROLLING_MINIMUM", "relay_fee_floor": 15658, "required_fee": 15658, "weight": 7829, "wire_bytes": 7377})
    if req.get("min_da_fee_rate") == 3000:
        return _zero_envelope({**common, "admit_class": "rejected", "da_bytes": 10, "da_fee_floor": 30000, "da_required_fee": 30000, "da_surcharge": 0, "dominant_floor": "da", "fee": "20000", "reject_reason": "DA_FEE_BELOW_STAGE_C_FLOOR", "relay_fee_floor": 8527, "required_fee": 30000, "weight": 8527, "wire_bytes": 7559})
    if req.get("min_da_fee_rate") == 1:
        return _zero_envelope({**common, "admit": True, "admit_class": "accepted", "da_bytes": 0, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "relay", "fee": "10000", "relay_fee_floor": 7829, "required_fee": 7829, "weight": 7829, "wire_bytes": 7377})
    utxo_cov = req["utxos"][0]["covenant_type"]
    err = "CORE_SIMPLICITY spend pre-ACTIVE" if utxo_cov == 0x0106 else "CORE_SIMPLICITY output pre-ACTIVE"
    return _zero_envelope({**common, "admit_class": "rejected", "da_bytes": 0, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "relay", "err": err, "fee": "900000", "relay_fee_floor": 418, "required_fee": 418, "weight": 418, "wire_bytes": 106})


def _mempool_fake_call_tool(req):
    if req["op"] == "mempool_relay_metadata_policy":
        return _relay_metadata_stub_resp(req)
    utxos = req.get("utxos", [])
    if not utxos:
        return {"ok": False, "err": "TX_ERR_PARSE", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
    return _mempool_stub_responses()[("da_fee_floor_policy", utxos[0]["value"])]


def _restore_env_var(name, previous):
    if previous is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = previous


def _count_corpus_ops_and_positive_cbb(loaded, expectations):
    ops, pos_cbb = set(), 0
    for item in loaded:
        gate = item.data["gate"]
        for v in item.data["vectors"]:
            ops.add(v["op"])
            if v["op"] == "connect_block_basic" and expectations[(gate, v["id"])].ok:
                pos_cbb += 1
    return len(ops), pos_cbb


class _GoProfileTestCase(unittest.TestCase):
    def setUp(self):
        super().setUp()
        prev_env = os.environ.get("RUBIN_CONFORMANCE_LOCAL_OPS")
        prev_int_env = os.environ.get("PYTHONINTMAXSTRDIGITS")
        prev_local_ops = runner.LOCAL_OPS
        os.environ.pop("RUBIN_CONFORMANCE_LOCAL_OPS", None)
        os.environ.pop("PYTHONINTMAXSTRDIGITS", None)
        runner.LOCAL_OPS = frozenset()
        self.addCleanup(_restore_env_var, "RUBIN_CONFORMANCE_LOCAL_OPS", prev_env)
        self.addCleanup(_restore_env_var, "PYTHONINTMAXSTRDIGITS", prev_int_env)
        self.addCleanup(setattr, runner, "LOCAL_OPS", prev_local_ops)
        if _HAS_INT_DIGIT_LIMIT:
            prev_digits = sys.get_int_max_str_digits()
            sys.set_int_max_str_digits(4300)
            self.addCleanup(sys.set_int_max_str_digits, prev_digits)
        run_patcher = mock.patch.object(runner, "run", side_effect=AssertionError("unexpected runner.run call in unit test"))
        run_patcher.start()
        self.addCleanup(run_patcher.stop)


class GoProfileInventoryAndCliTests(_GoProfileTestCase):
    def test_inventory_manifest_and_selection_hashes_match_corpus(self):
        loaded = runner.load_go_fixtures()
        self.assertEqual(len(loaded), 48)
        self.assertEqual(runner.check_review_inventory_manifest(loaded), [])
        _sel_full, full_pairs, full_err = runner._select_go_fixtures(loaded, None)
        self.assertEqual(full_err, [])
        self.assertEqual(len(full_pairs), 556)
        self.assertEqual(len(set(full_pairs)), 556)
        self.assertEqual(runner.inventory_pairs_sha256(full_pairs), FULL_INVENTORY_SHA256)
        expectations, auth_problems = runner._preflight_go_expectations(loaded)
        self.assertEqual(auth_problems, [])
        self.assertEqual(len(expectations), 556)
        self.assertEqual(sum(1 for exp in expectations.values() if not exp.ok), 234)
        op_count, pos_cbb = _count_corpus_ops_and_positive_cbb(loaded, expectations)
        self.assertEqual((op_count, pos_cbb), (52, 122))
        _sel_f, filt_pairs, filt_err = runner._select_go_fixtures(loaded, ["CV-MEMPOOL", "CV-DA-FEE-FLOOR"])
        self.assertEqual(filt_err, [])
        self.assertEqual(len(filt_pairs), 32)
        self.assertEqual(runner.inventory_pairs_sha256(filt_pairs), FILTERED_MEMPOOL_SHA256)
        _sel_pv, pv_pairs, pv_err = runner._select_go_fixtures(loaded, list(PV_GATES))
        self.assertEqual(pv_err, [])
        self.assertEqual(len(pv_pairs), 7)
        self.assertEqual(runner.inventory_pairs_sha256(pv_pairs), PV_INVENTORY_SHA256)

    def test_review_inventory_manifest_rejects_altered_missing_and_extra(self):
        loaded = runner.load_go_fixtures()
        first = loaded[0]
        cases = (
            ("altered_sha", [runner.LoadedFixture(first.filename, "00" * 32, first.data)] + loaded[1:], f"inventory {first.filename}: expected sha256=", f"got={'00' * 32}"),
            ("missing_entry", loaded[1:], f"inventory {first.filename}: expected sha256=", "got=None"),
            ("extra_unlisted", loaded + [runner.LoadedFixture("CV-EXTRA.json", "00" * 32, {"gate": "CV-EXTRA", "vectors": []})], "inventory CV-EXTRA.json: unlisted fixture file", "unlisted fixture file"),
        )
        for label, mutated, needle, detail in cases:
            with self.subTest(case=label):
                probs = runner.check_review_inventory_manifest(mutated)
                self.assertEqual(len(probs), 1)
                _assert_problem(self, probs, needle)
                _assert_problem(self, probs, detail)

    def test_go_only_cli_syntax_errors_exit_two_without_lookup(self):
        invalid_cases = [
            ["--go-only", "--go-only"], ["--go-only", "--only-gates"], ["--go-only", "--only-gates", ""], ["--go-only", "--only-gates", "CV-MEMPOOL", "CV-MEMPOOL"],
            ["--go-only", "--only-gates", "CV-MEMPOOL", "--only-gates", "CV-DA-FEE-FLOOR"], ["--go-only", "--list-gates", "--only-gates", "CV-MEMPOOL"],
            ["--go-only", "--unknown-flag"], ["--go-o"], ["--go-only", "--list-g"], ["--go-only", "--only-g", "CV-POW"], ["--go-only", "--only-g=CV-POW"],
        ]
        for argv in invalid_cases:
            with self.subTest(argv=argv), mock.patch.object(runner, "load_go_fixtures") as load_fn, mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                with self.assertRaises(SystemExit) as cm:
                    runner.main(argv)
                self.assertEqual(cm.exception.code, 2)
                self.assertIn("usage:", stderr.getvalue().lower())
                load_fn.assert_not_called()
                build_fn.assert_not_called()

    def test_legacy_cli_preserves_abbreviated_flags(self):
        with mock.patch.object(runner, "build_go_tool") as bgo, mock.patch.object(runner, "build_tools") as bdual, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc_list = runner.main(["--list-g"])
        self.assertEqual(rc_list, 0)
        lines = stdout.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 48)
        self.assertIn("CV-POW", lines)
        bgo.assert_not_called()
        bdual.assert_not_called()
        fixtures = _repo_fixtures_by_gate()
        two_fixtures = [deepcopy(fixtures["CV-POW"].data), deepcopy(fixtures["CV-MEMPOOL"].data)]
        with mock.patch.object(runner, "load_fixtures", return_value=two_fixtures), mock.patch.object(runner, "build_tools", return_value=(pathlib.Path("go-cli"), pathlib.Path("rust-cli"))) as bdual, mock.patch.object(runner, "validate_vector", return_value=([], False)) as val_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc_only = runner.main(["--only-g", "CV-POW"])
        self.assertEqual(rc_only, 0)
        self.assertIn(f"PASS: {len(two_fixtures[0]['vectors'])} vectors", stdout.getvalue())
        bdual.assert_called_once()
        self.assertEqual(val_fn.call_count, len(two_fixtures[0]["vectors"]))
        self.assertEqual({call.args[0] for call in val_fn.call_args_list}, {"CV-POW"})

    def test_setup_isolates_ambient_local_ops_and_restores_on_cleanup(self):
        class _ProbeCase(_GoProfileTestCase):
            def runTest(self):
                pass
        prev_digits = sys.get_int_max_str_digits() if _HAS_INT_DIGIT_LIMIT else None
        if _HAS_INT_DIGIT_LIMIT:
            sys.set_int_max_str_digits(0)
            self.addCleanup(sys.set_int_max_str_digits, prev_digits)
        env_patch = {"RUBIN_CONFORMANCE_LOCAL_OPS": "compact_shortid", "PYTHONINTMAXSTRDIGITS": "0"}
        with mock.patch.dict(os.environ, env_patch), mock.patch.object(runner, "LOCAL_OPS", frozenset({"compact_shortid"})):
            probe = _ProbeCase()
            probe.setUp()
            try:
                self.assertNotIn("RUBIN_CONFORMANCE_LOCAL_OPS", os.environ)
                self.assertNotIn("PYTHONINTMAXSTRDIGITS", os.environ)
                self.assertEqual(runner.LOCAL_OPS, frozenset())
                if _HAS_INT_DIGIT_LIMIT:
                    self.assertEqual(sys.get_int_max_str_digits(), 4300)
                with mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", side_effect=lambda _p, req: _mempool_fake_call_tool(req)), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                    rc = runner.main(["--go-only", "--only-gates", "CV-MEMPOOL"])
                self.assertEqual(rc, 0)
                self.assertIn("PASS: 12 vectors", stdout.getvalue())
            finally:
                probe.doCleanups()
            self.assertEqual(os.environ.get("RUBIN_CONFORMANCE_LOCAL_OPS"), "compact_shortid")
            self.assertEqual(os.environ.get("PYTHONINTMAXSTRDIGITS"), "0")
            self.assertEqual(runner.LOCAL_OPS, frozenset({"compact_shortid"}))
            if _HAS_INT_DIGIT_LIMIT:
                self.assertEqual(sys.get_int_max_str_digits(), 0)

    def test_go_only_cli_subprocess_empty_only_gates_exits_two(self):
        proc = subprocess.run([sys.executable, str(RUNNER_SCRIPT), "--go-only", "--only-gates"], cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr.decode("utf-8").lower())

    def test_go_only_rejects_local_ops_override_before_build(self):
        with mock.patch.dict(os.environ, {"RUBIN_CONFORMANCE_LOCAL_OPS": "compact_shortid"}), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc = runner.main(["--go-only", "--only-gates", "CV-COMPACT"])
        self.assertEqual(rc, 1)
        self.assertIn("RUBIN_CONFORMANCE_LOCAL_OPS", stdout.getvalue())
        build_fn.assert_not_called()
        env = dict(os.environ)
        env["RUBIN_CONFORMANCE_LOCAL_OPS"] = "compact_shortid"
        proc = subprocess.run([sys.executable, str(RUNNER_SCRIPT), "--go-only", "--only-gates", "CV-COMPACT"], cwd=str(REPO_ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("RUBIN_CONFORMANCE_LOCAL_OPS", proc.stdout.decode("utf-8"))

    def test_go_only_ignores_and_rejects_module_local_ops(self):
        self.assertNotIn("RUBIN_CONFORMANCE_LOCAL_OPS", os.environ)
        with mock.patch.object(runner, "LOCAL_OPS", frozenset({"compact_shortid"})), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc = runner.main(["--go-only", "--only-gates", "CV-COMPACT"])
        self.assertEqual(rc, 1)
        self.assertIn("RUBIN_CONFORMANCE_LOCAL_OPS", stdout.getvalue())
        build_fn.assert_not_called()
        lf = _repo_fixtures_by_gate()["CV-COMPACT"]
        vec = _find_vector(lf, "CV-C-01")
        dispatched, completed = [], []
        ctx = runner.GoRunContext(lf.filename, lf.sha256, dispatched, completed)
        with mock.patch.object(runner, "LOCAL_OPS", frozenset({"compact_shortid"})), mock.patch.object(runner, "validate_local_vector") as local_fn, mock.patch.object(runner, "call_tool", return_value=_zero_envelope({"short_id": "b50c6fb86b2f"})) as call_fn:
            probs, skipped = runner.normalize_validation_result(runner.validate_vector("CV-COMPACT", vec, pathlib.Path("go-cli"), None, _vectors_by_id(lf), go_only=True, go_context=ctx))
        self.assertFalse(skipped)
        self.assertEqual(probs, [])
        self.assertEqual(completed, [("CV-COMPACT", "CV-C-01")])
        call_fn.assert_called_once()
        local_fn.assert_not_called()

    def test_go_only_selection_failures_outrank_build(self):
        with mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc = runner.main(["--go-only", "--only-gates", "CV-NOT-REAL"])
        self.assertEqual(rc, 1)
        self.assertEqual(stdout.getvalue(), "FAIL unknown gate(s): CV-NOT-REAL\n")
        build_fn.assert_not_called()
        retired_cases = (
            ("retired_only", frozenset({"CV-RETIRED"}), ["--go-only", "--only-gates", "CV-RETIRED"]),
            ("mixed_retired", frozenset({"CV-RETIRED"}), ["--go-only", "--only-gates", "CV-MEMPOOL", "CV-RETIRED"]),
            ("unfiltered_retired", frozenset({"CV-POW"}), ["--go-only"]),
        )
        for label, retired_set, argv in retired_cases:
            with self.subTest(case=label), mock.patch.object(runner, "RETIRED_GATES", retired_set), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(argv)
            self.assertEqual(rc, 1)
            self.assertIn("retired gate(s)", stdout.getvalue())
            build_fn.assert_not_called()

    def test_legacy_dual_mode_skips_retired_gates(self):
        with mock.patch.object(runner, "RETIRED_GATES", frozenset({"CV-POW"})), mock.patch.object(runner, "build_tools") as bdual, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc_ret = runner.main(["--only-gates", "CV-POW"])
        self.assertEqual(rc_ret, 0)
        self.assertIn("retired gates skipped", stdout.getvalue())
        bdual.assert_not_called()
        with mock.patch.object(runner, "RETIRED_GATES", frozenset({"CV-POW"})), mock.patch.object(runner, "build_tools", return_value=(pathlib.Path("go-cli"), pathlib.Path("rust-cli"))) as bdual, mock.patch.object(runner, "validate_vector", return_value=([], False)) as val_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc_mix = runner.main(["--only-gates", "CV-POW", "CV-MEMPOOL"])
        self.assertEqual(rc_mix, 0)
        self.assertIn("PASS: 12 vectors", stdout.getvalue())
        self.assertIn("retired gates skipped", stdout.getvalue())
        bdual.assert_called_once()
        self.assertEqual(val_fn.call_count, 12)
        self.assertEqual({call.args[0] for call in val_fn.call_args_list}, {"CV-MEMPOOL"})

    def test_go_only_rejects_duplicate_identities_and_empty_selection_before_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            dup_file = pathlib.Path(tmp) / "CV-DUP.json"
            dup_vec = {"id": "DUP-1", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": True}
            dup_file.write_text(json.dumps({"gate": "CV-DUP", "vectors": [dup_vec, dict(dup_vec)]}), encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc_dup = runner.main(["--go-only"])
            self.assertEqual(rc_dup, 1)
            self.assertIn("CV-DUP/DUP-1: duplicate fixture identity", stdout.getvalue())
            build_fn.assert_not_called()
        with tempfile.TemporaryDirectory() as empty_tmp:
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(empty_tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc_empty = runner.main(["--go-only"])
            self.assertEqual(rc_empty, 1)
            self.assertIn("empty active gate selection", stdout.getvalue())
            build_fn.assert_not_called()

    def test_go_only_rejects_non_object_fixture_roots_before_build(self):
        cases = (("[]", "fixture root must be JSON object"), ("null", "fixture root must be JSON object"), ("42", "fixture root must be JSON object"), ('{"gate": ["bad"], "vectors": []}', "fixture gate must be string"))
        for payload, needle in cases:
            with tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / "CV-BAD.json").write_text(payload, encoding="utf-8")
                for argv in (["--go-only"], ["--go-only", "--only-gates", "CV-BAD"]):
                    with self.subTest(payload=payload, argv=argv), mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                        rc = runner.main(argv)
                    self.assertEqual(rc, 1)
                    self.assertIn("FAIL", stdout.getvalue())
                    self.assertIn(needle, stdout.getvalue())
                    build_fn.assert_not_called()

    def test_go_only_preflight_refusals_before_build(self):
        w_base = {"id": "V1", "op": "tx_weight_and_stats", "tx_hex": "00", "expect_ok": True, "expect_da_bytes": 0, "expect_anchor_bytes": 0}
        rot_base = {"id": "V1", "op": "rotation_native_create_suites", "height": 0, "rotation_descriptor": {}, "expect_ok": True}
        cases = (
            ("CV-NOAUTH", {"id": "V1", "op": "compact_orphan_limits", "expect_ok": True}, "CV-NOAUTH/V1: missing expected authority for admit"),
            ("CV-NOERR", {"id": "V2", "op": "pow_check", "expect_ok": False}, "CV-NOERR/V2: missing expect_err for refusal"),
            ("CV-BADOP", {"id": "V3", "expect_ok": True}, "CV-BADOP/V3: unsupported or missing op None"),
            ("CV-BADOP", {"id": "V3", "op": "nonexistent_op", "expect_ok": True}, "CV-BADOP/V3: unsupported or missing op 'nonexistent_op'"),
            *(("CV-U64", {**w_base, "expect_weight": bad}, "weight expected uint64 int") for bad in ("242", True, -1, runner.MAX_U64 + 1)),
            ("CV-DAU64", {"id": "V1", "op": "da_fee_floor_policy", "tx_hex": "00", "expect_ok": True, "expect_admit": True, "expect_admit_class": "standard", "expect_da_bytes": 0, "expect_da_fee_floor": 0, "expect_da_required_fee": 0, "expect_da_surcharge": 0, "expect_dominant_floor": "relay", "expect_relay_fee_floor": 0, "expect_weight": 0, "expect_required_fee": "2000"}, "required_fee expected uint64 int"),
            *(("CV-OK", {"id": "V1", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": bad}, "expect_ok expected bool") for bad in ("false", 0)),
            ("CV-TTL", {"id": "V1", "op": "compact_state_machine", "expect_ok": True, "expect_evicted": False, "expect_final_state": "C", "expect_pinned": False, "expect_ttl": True, "expect_ttl_reset_count": 0, "expect_checkblock_results": []}, "ttl expected int"),
            *(("CV-ROT", {**rot_base, "expect_suite_ids": bad}, "suite_ids byte out of range") for bad in ([256], [-1])),
            ("CV-MODES", {"id": "V1", "op": "compact_sendcmpct_modes", "expect_ok": True, "expect_modes": [False]}, "invalid_indices expected int list"),
        )
        for idx, (gate, vector, needle) in enumerate(cases):
            with self.subTest(idx=idx, gate=gate, op=vector.get("op")), tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / f"{gate}.json").write_text(json.dumps({"gate": gate, "vectors": [vector]}), encoding="utf-8")
                with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                    rc = runner.main(["--go-only"])
                self.assertEqual(rc, 1)
                self.assertIn(needle, stdout.getvalue())
                build_fn.assert_not_called()
        lf_p = _repo_fixtures_by_gate()["CV-PARSE"]
        exp_c, probs_c = runner.resolve_go_expectation("CV-PARSE", dict(_find_vector(lf_p, "PARSE-01"), expect_consumed=21), lf_p.filename, lf_p.sha256)
        self.assertIsNone(exp_c)
        _assert_problem(self, probs_c, "conflicting fixture and supplement key consumed")

    def test_list_gates_enumerates_without_building_clients(self):
        for argv in (["--list-gates"], ["--go-only", "--list-gates"]):
            with self.subTest(argv=argv), mock.patch.object(runner, "build_go_tool") as bgo, mock.patch.object(runner, "build_tools") as bdual, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(argv)
            self.assertEqual(rc, 0)
            lines = stdout.getvalue().strip().splitlines()
            self.assertEqual(len(lines), 48)
            self.assertIn("CV-MEMPOOL", lines)
            bgo.assert_not_called()
            bdual.assert_not_called()

    def test_go_only_builds_only_go_cli_without_cargo(self):
        recorded_cmds = []
        def fake_run(cmd, cwd):
            recorded_cmds.append((list(cmd), pathlib.Path(cwd)))
            out_idx = cmd.index("-o") + 1
            pathlib.Path(cmd[out_idx]).write_text("stub", encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(runner, "BIN_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "run", side_effect=fake_run):
            go_cli = runner.build_go_tool()
            self.assertTrue(go_cli.exists())
        self.assertEqual(len(recorded_cmds), 1)
        self.assertEqual(recorded_cmds[0][0][0], "go")
        self.assertNotIn("cargo", recorded_cmds[0][0])
        sentinel_cli, seen_paths = pathlib.Path(tempfile.gettempdir()) / "expected-go-cli", []
        def fake_call(tool_path, req):
            seen_paths.append(tool_path)
            return _mempool_fake_call_tool(req)
        with mock.patch.object(runner, "build_go_tool", return_value=sentinel_cli) as bgo, mock.patch.object(runner, "build_tools") as bdual, mock.patch.object(runner, "call_tool", side_effect=fake_call), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc = runner.main(["--go-only", "--only-gates", "CV-MEMPOOL"])
        self.assertEqual(rc, 0)
        pairs = [("CV-MEMPOOL", v["id"]) for v in _repo_fixtures_by_gate()["CV-MEMPOOL"].data["vectors"]]
        self.assertEqual(stdout.getvalue(), f"PASS: 12 vectors (go-only, sha256={runner.inventory_pairs_sha256(pairs)})\n")
        self.assertEqual(seen_paths, [sentinel_cli] * 12)
        bgo.assert_called_once()
        bdual.assert_not_called()

    def test_go_only_rejects_malformed_fixture_structure_and_empty_ids_before_build(self):
        cases = (
            ("empty_obj", {}, "invalid fixture structure"),
            ("bad_vectors", {"gate": "CV-X", "vectors": "bad"}, "invalid fixture structure"),
            ("empty_id", {"gate": "CV-X", "vectors": [{"id": "", "op": "pow_check", "expect_ok": True}]}, "missing or invalid vector id"),
            ("non_dict_vec", {"gate": "CV-X", "vectors": ["bad"]}, "missing or invalid vector id"),
        )
        for label, payload, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / "CV-X.json").write_text(json.dumps(payload), encoding="utf-8")
                with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                    rc = runner.main(["--go-only"])
                self.assertEqual(rc, 1)
                self.assertIn(expected, stdout.getvalue())
                build_fn.assert_not_called()

    def test_unserializable_request_fails_before_dispatch_and_stub_not_invoked(self):
        vec = {"id": "OD-OVF-1", "op": "output_descriptor_bytes", "input": {"covenant_type": "0x" + "f" * 4000, "covenant_data_hex": ""}, "expected_hex": "00"}
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "CV-OD-OVF.json").write_text(json.dumps({"gate": "CV-OD-OVF", "vectors": [vec]}), encoding="utf-8")
            marker = pathlib.Path(tmp) / "invoked.marker"
            stub = _write_stub_script(tmp, "go-stub.py", f"import pathlib, sys\nsys.stdin.read()\npathlib.Path({str(marker)!r}).write_text('called', encoding='utf-8')\n")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=stub), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
            out = stdout.getvalue()
            self.assertEqual(rc, 1)
            self.assertNotIn("PASS:", out)
            if _HAS_INT_DIGIT_LIMIT:
                self.assertFalse(marker.exists())
                self.assertIn("CV-OD-OVF/OD-OVF-1: request build failed", out)
                self.assertIn("CV-OD-OVF/OD-OVF-1: missing from dispatched identities", out)
                self.assertNotIn("response validation failed", out)
                ctx = runner.GoRunContext("CV-OD-OVF.json", "00" * 32, [], [])
                probs, _skipped = runner.normalize_validation_result(runner.validate_vector("CV-OD-OVF", vec, stub, None, {"OD-OVF-1": vec}, go_only=True, go_context=ctx))
                self.assertEqual(ctx.dispatched, [])
                _assert_problem(self, probs, "request build failed")
        huge = 10**4301
        prev = sys.get_int_max_str_digits() if _HAS_INT_DIGIT_LIMIT else None
        if _HAS_INT_DIGIT_LIMIT:
            sys.set_int_max_str_digits(0)
        try:
            _assert_problem(self, runner.validate_go_response("CV-T", "U-U64", {"ok": True, "weight": huge}, runner.GoExpectation(True, None, (runner.GoFieldSpec("weight", "u64", 1, "required"),))), "out of uint64 range")
            _assert_problem(self, runner.validate_go_response("CV-T", "U-FLT", {"ok": True, "fill_pct": huge}, runner.GoExpectation(True, None, (runner.GoFieldSpec("fill_pct", "float", 93.75, "required"),))), "expected finite number")
            _assert_problem(self, runner.validate_go_response("CV-T", "U-LST", {"ok": True, "invalid_indices": [huge]}, runner.GoExpectation(True, None, (runner.GoFieldSpec("invalid_indices", "list_int_ordered", [0], "required"),))), "invalid_indices expected=")
        finally:
            if _HAS_INT_DIGIT_LIMIT:
                sys.set_int_max_str_digits(prev)

    def test_go_only_build_failure_returns_one_without_dispatch(self):
        cases = (("runtime_error", RuntimeError("command failed: go build ..."), "command failed: go build ..."), ("os_error", FileNotFoundError("go"), "go"))
        for label, exc, detail in cases:
            with self.subTest(case=label), mock.patch.object(runner, "build_go_tool", side_effect=exc) as build_fn, mock.patch.object(runner, "call_tool") as call_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only", "--only-gates", "CV-MEMPOOL"])
            self.assertEqual(rc, 1)
            self.assertIn("FAIL build:", stdout.getvalue())
            self.assertIn(detail, stdout.getvalue())
            self.assertNotIn("PASS:", stdout.getvalue())
            build_fn.assert_called_once()
            call_fn.assert_not_called()

    def test_reconciliation_rejects_skipped_and_duplicated_identities(self):
        planned = [("CV-G", "V1"), ("CV-G", "V2"), ("CV-G", "V3")]
        _assert_problem(self, runner._reconcile_go_identities(planned, [("CV-G", "V1"), ("CV-G", "V3")], "completed"), "CV-G/V2: missing from completed")
        _assert_problem(self, runner._reconcile_go_identities(planned, [("CV-G", "V1"), ("CV-G", "V1"), ("CV-G", "V3")], "completed"), "CV-G/V2: completed order mismatch at slot 1 got=CV-G/V1")
        _assert_problem(self, runner._reconcile_go_identities(planned, [("CV-G", "V1"), ("CV-G", "V3"), ("CV-G", "V2")], "completed"), "CV-G/V2: completed order mismatch at slot 1 got=CV-G/V3")
        _assert_problem(self, runner._reconcile_go_identities(planned, planned + [planned[-1]], "completed"), "CV-G/V3: trailing completed identity at slot 3")
        def fake_exec_dup(item, _exps, _cli, dispatched, completed):
            gate = item.data["gate"]
            first = (gate, item.data["vectors"][0]["id"])
            for v in item.data["vectors"]:
                dispatched.append((gate, v["id"]))
                completed.append(first)
            return []
        with mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "_execute_go_fixture", side_effect=fake_exec_dup), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc = runner.main(["--go-only", "--only-gates", "CV-OUTPUT-DESCRIPTOR"])
        self.assertEqual(rc, 1)
        self.assertNotIn("PASS:", stdout.getvalue())
        self.assertIn("missing from completed", stdout.getvalue())

    def test_reconciliation_rejects_omitted_dispatched_identity_end_to_end(self):
        def fake_exec_omit_disp(item, _exps, _cli, dispatched, completed):
            gate = item.data["gate"]
            first = (gate, item.data["vectors"][0]["id"])
            for v in item.data["vectors"]:
                dispatched.append(first)
                completed.append((gate, v["id"]))
            return []
        with mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "_execute_go_fixture", side_effect=fake_exec_omit_disp), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc = runner.main(["--go-only", "--only-gates", "CV-OUTPUT-DESCRIPTOR"])
        self.assertEqual(rc, 1)
        self.assertNotIn("PASS:", stdout.getvalue())
        self.assertIn("missing from dispatched", stdout.getvalue())

    def test_legacy_dual_mode_process_boundary_detects_disagreement(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "calls.log"
            go_stub = _write_stub_script(tmp, "go_stub.py", f"import json, sys\nreq = json.loads(sys.stdin.read())\nopen({str(log_path)!r}, 'a').write('go:' + req['op'] + '\\n')\nprint(json.dumps({{'ok': True, 'weight': 418, 'da_bytes': 0, 'anchor_bytes': 0, 'admit': True, 'admit_class': 'accepted', 'dominant_floor': 'relay', 'fee': '419', 'relay_fee_floor': 418, 'da_fee_floor': 0, 'da_surcharge': 0, 'da_required_fee': 0, 'required_fee': 418}}))\n")
            rust_stub = _write_stub_script(tmp, "rust_stub.py", f"import json, sys\nreq = json.loads(sys.stdin.read())\nopen({str(log_path)!r}, 'a').write('rust:' + req['op'] + '\\n')\nprint(json.dumps({{'ok': True, 'weight': 418, 'da_bytes': 0, 'anchor_bytes': 0, 'admit': False, 'admit_class': 'unavailable', 'dominant_floor': 'relay', 'fee': '419', 'relay_fee_floor': 418, 'da_fee_floor': 0, 'da_surcharge': 0, 'da_required_fee': 0, 'required_fee': 999}}))\n")
            fixture = [{"gate": "CV-MEMPOOL", "vectors": [_find_vector(_repo_fixtures_by_gate()["CV-MEMPOOL"], "CV-MEMPOOL-01-ROLLING-FLOOR-ACCEPTED")]}]
            with mock.patch.object(runner, "load_fixtures", return_value=fixture), mock.patch.object(runner, "build_tools", return_value=(go_stub, rust_stub)), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--only-gates", "CV-MEMPOOL"])
            self.assertEqual(rc, 1)
            self.assertIn("admit mismatch", stdout.getvalue())
            self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["go:da_fee_floor_policy", "rust:da_fee_floor_policy"])

    def test_go_only_request_build_and_response_stage_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_req = {"id": "BAD-REQ", "op": "block_hash", "expect_ok": True, "expect_block_hash": "aa" * 32}
            (pathlib.Path(tmp) / "CV-BADREQ.json").write_text(json.dumps({"gate": "CV-BADREQ", "vectors": [bad_req]}), encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool") as call_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
            self.assertEqual(rc, 1)
            self.assertIn("CV-BADREQ/BAD-REQ: request build failed", stdout.getvalue())
            call_fn.assert_not_called()
            ok_req = dict(bad_req, id="POST-ERR", header_hex="00")
            (pathlib.Path(tmp) / "CV-BADREQ.json").write_text(json.dumps({"gate": "CV-BADREQ", "vectors": [ok_req]}), encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", return_value={"ok": True}), mock.patch.object(runner, "validate_go_response", side_effect=ValueError("post-dispatch error")), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc_post = runner.main(["--go-only"])
            self.assertEqual(rc_post, 1)
            self.assertIn("CV-BADREQ/POST-ERR: response validation failed", stdout.getvalue())
            self.assertNotIn("request build failed", stdout.getvalue())

    def test_call_tool_and_go_only_reject_invalid_stdout_boundaries(self):
        vec1 = {"id": "V1", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": True}
        vec2 = {"id": "V2", "op": "pow_check", "header_hex": "01", "target_hex": "00", "expect_ok": True}
        cases = (
            ("nan_const", b'{"ok":false,"err":"e","diagnostics":{"x":NaN}}\n', "tool returned non-json", "non-JSON constant: NaN"),
            ("bad_utf8", b'{"ok":false,"err":"e","diagnostics":{"x":"\xff"}}\n', "tool returned non-utf8", "dispatch failed"),
            ("deep_nest", b"[" * 1200 + b"]" * 1200 + b"\n", "tool returned non-json", "dispatch failed"),
            ("deep_obj", b'{"a":' * 300 + b'1' + b'}' * 300 + b'\n', "tool returned non-json", "JSON nesting exceeds max depth"),
            ("list_257", b'{"ok":false,"err":"e","diagnostics":{"x":' + b"[" * 255 + b"1" + b"]" * 255 + b"}}\n", "tool returned non-json", "JSON nesting exceeds max depth 256"),
            ("obj_257", b'{"a":' * 257 + b"1" + b"}" * 257 + b"\n", "tool returned non-json", "JSON nesting exceeds max depth 256"),
            ("dup_key", b'{"ok":false,"ok":true,"weight":0,"anchor_bytes":0,"da_bytes":0}\n', "tool returned non-json", "duplicate JSON key: ok"),
            ("dup_surr", b'{"ok":false,"diagnostics":{"\\ud800":1,"\\ud800":2}}\n', "tool returned non-json", "duplicate JSON key: \\ud800"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            (tmp_dir / "CV-OUT.json").write_text(json.dumps({"gate": "CV-OUT", "vectors": [vec1, vec2]}), encoding="utf-8")
            bad_path, log_path = tmp_dir / "bad_out.bin", tmp_dir / "calls.log"
            stub = _write_stub_script(tmp, "out_stub.py", f"import json, pathlib, sys\nreq = json.loads(sys.stdin.read())\nwith open({str(log_path)!r}, 'a', encoding='utf-8') as f:\n    f.write(req['header_hex'] + '\\n')\nraw = pathlib.Path({str(bad_path)!r}).read_bytes() if req['header_hex'] == '00' else b'{{\"ok\":true,\"weight\":0,\"anchor_bytes\":0,\"da_bytes\":0}}\\n'\nsys.stdout.buffer.write(raw)\n")
            for label, raw_out, needle, detail in cases:
                with self.subTest(case=label):
                    bad_path.write_bytes(raw_out)
                    log_path.write_text("", encoding="utf-8")
                    with self.assertRaises(RuntimeError) as cm:
                        runner.call_tool(stub, {"op": "pow_check", "header_hex": "00", "target_hex": "00"})
                    self.assertIn(needle, str(cm.exception))
                    str(cm.exception).encode("utf-8")
                    log_path.write_text("", encoding="utf-8")
                    with mock.patch.object(runner, "FIXTURES_DIR", tmp_dir), mock.patch.object(runner, "build_go_tool", return_value=stub), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                        rc = runner.main(["--go-only"])
                    self.assertEqual(rc, 1)
                    self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["00", "01"])
                    out = stdout.getvalue()
                    self.assertIn(f"CV-OUT/V1: dispatch failed: {needle}", out)
                    self.assertIn(detail, out)
                    self.assertIn("CV-OUT/V1: missing from completed identities", out)
                    self.assertNotIn("CV-OUT/V1: missing from dispatched", out)
                    self.assertNotIn("CV-OUT/V2:", out)
                    self.assertNotIn("PASS:", out)
            bad_path.write_bytes(b'{"ok":false,"err":"e","diagnostics":{"x":' + b"[" * 254 + b"1" + b"]" * 254 + b"}}\n")
            ok_256 = runner.call_tool(stub, {"op": "pow_check", "header_hex": "00", "target_hex": "00"})
            self.assertEqual((ok_256["ok"], ok_256["err"], type(ok_256["diagnostics"]["x"])), (False, "e", list))
            self.assertIsInstance(runner._loads_strict_json('{"a":' * 256 + "1" + "}" * 256), dict)

    def test_go_only_fixture_load_rejects_deep_nesting_and_nan_before_build(self):
        cases = (
            ("deep_nest", "[" * 1200 + "]" * 1200, "FAIL fixture load:"),
            ("deep_obj", '{"gate":"CV-D","vectors":[{"id":"V1","x":' + '{"a":' * 300 + '1' + '}' * 300 + '}]}', "JSON nesting exceeds max depth"),
            ("list_257", "[" * 257 + "]" * 257, "JSON nesting exceeds max depth 256"),
            ("obj_257", '{"gate":"CV-D","vectors":[{"id":"V1","x":' + '{"a":' * 254 + "1" + "}" * 254 + "}]}", "JSON nesting exceeds max depth 256"),
            ("nan_const", '{"gate": "CV-NAN", "vectors": [{"id": "V1", "x": NaN}]}', "non-JSON constant: NaN"),
            ("inf_const", '{"gate": "CV-INF", "vectors": [{"id": "V1", "x": Infinity}]}', "non-JSON constant: Infinity"),
            ("dup_key", '{"gate":"CV-DUPK","vectors":[{"id":"V1","op":"pow_check","expect_ok":false,"expect_ok":true}]}', "duplicate JSON key: expect_ok"),
            ("bad_utf8", b'{"gate":"CV-BADUTF8","vectors":[{"id":"V1","op":"pow_check","header_hex":"00","target_hex":"00","note":"\xff","expect_ok":true}]}', "invalid start byte"),
        )
        for label, payload, detail in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / "CV-BAD.json").write_bytes(payload if isinstance(payload, bytes) else payload.encode("utf-8"))
                with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                    rc = runner.main(["--go-only"])
                self.assertEqual(rc, 1)
                out = stdout.getvalue()
                self.assertIn("FAIL fixture load:", out)
                self.assertIn(detail, out)
                build_fn.assert_not_called()
        with tempfile.TemporaryDirectory() as tmp:
            ok_256 = '{"gate":"CV-D256","vectors":[{"id":"V1","op":"pow_check","header_hex":"00","target_hex":"00","expect_ok":true,"note":' + "[" * 253 + "1" + "]" * 253 + "}]}"
            (pathlib.Path(tmp) / "CV-D256.json").write_text(ok_256, encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", return_value=_zero_envelope({})), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc_ok = runner.main(["--go-only"])
            self.assertEqual(rc_ok, 0)
            self.assertIn("PASS: 1 vectors", stdout.getvalue())

    def test_go_only_identities_reject_delimiters_surrogates_and_allow_utf8(self):
        ok_vec = {"id": "V1", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": True}
        bad_fixtures = (
            ("gate_tab", {"gate": "CV-A\tB", "vectors": [ok_vec]}, "invalid fixture structure ('CV-A\\tB')"),
            ("id_nl", {"gate": "CV-ID", "vectors": [{**ok_vec, "id": "V\n1"}]}, "missing or invalid vector id ('V\\n1')"),
            ("gate_surr", {"gate": "CV-\ud800", "vectors": [ok_vec]}, "invalid fixture structure ('CV-\\ud800')"),
            ("id_surr", {"gate": "CV-ID", "vectors": [{**ok_vec, "id": "\ud800"}]}, "missing or invalid vector id ('\\ud800')"),
            ("expect_surr", {"gate": "CV-ID", "vectors": [{**ok_vec, "expect_\ud800": 1}]}, "unsupported expectation key expect_\\ud800"),
        )
        for label, payload, needle in bad_fixtures:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / "CV-IDENT.json").write_text(json.dumps(payload), encoding="utf-8")
                rc, out, build_fn = _capture_strict_utf8_main(["--go-only"], pathlib.Path(tmp))
                self.assertEqual(rc, 1)
                self.assertIn(needle, out)
                self.assertTrue(out.isascii())
                build_fn.assert_not_called()
        for bad_pair in (("CV-A\tB", "C"), ("CV-A", "V\n1"), ("CV-A", "V\r1"), ("CV-A", "V\x001"), ("\ud800", "C"), ("CV-A", "\ud800")):
            with self.subTest(pair=ascii(bad_pair)), self.assertRaises(ValueError):
                runner.inventory_pairs_sha256([bad_pair])
        uni_sha = hashlib.sha256("CV-ТЕСТ\tid-✓\n".encode("utf-8")).hexdigest()
        self.assertEqual(runner.inventory_pairs_sha256([("CV-ТЕСТ", "id-✓")]), uni_sha)
        with tempfile.TemporaryDirectory() as tmp:
            uni_payload = {"gate": "CV-ТЕСТ", "vectors": [{**ok_vec, "id": "id-✓"}]}
            (pathlib.Path(tmp) / "CV-UNI.json").write_text(json.dumps(uni_payload, ensure_ascii=False), encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", return_value=_zero_envelope({})), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc_uni = runner.main(["--go-only"])
            self.assertEqual(rc_uni, 0)
            self.assertEqual(stdout.getvalue(), f"PASS: 1 vectors (go-only, sha256={uni_sha})\n")
        class _BadRepr:
            def __repr__(self):
                return "\ud800"
        deep, d256, deep_obj, o256 = 1, 1, 1, 1
        for i in range(1200):
            deep = [deep]
            if i < 300:
                deep_obj = {"a": deep_obj}
            if i == 255:
                d256, o256 = deep, deep_obj
        self.assertEqual((runner._safe_repr(_BadRepr()), runner._safe_repr(deep), runner._safe_repr(deep_obj)), ("\\ud800", "<list>", "<dict>"))
        self.assertEqual((runner._safe_repr([d256]), runner._safe_repr({"a": o256})), ("<list>", "<dict>"))
        self.assertTrue(runner._safe_repr(d256).startswith("["))
        self.assertTrue(runner._safe_repr(o256).startswith("{"))

    def test_go_only_diagnostics_escape_surrogates_on_strict_utf8(self):
        ok_vec = {"id": "V1", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": True}
        cases = (
            ("extra_key", ["--go-only"], ok_vec, _zero_envelope({"\ud800": 1}), "unexpected key \\ud800"),
            ("retarget_mode", ["--go-only"], {"id": "V1", "op": "retarget_v1", "target_old": "00" * 32, "timestamp_first": 0, "timestamp_last": 1, "window_pattern": {"mode": "\ud800"}, "expect_ok": True, "expect_target_new": "00" * 32}, {}, "unknown window_pattern.mode=\\ud800"),
            ("bad_u128", ["--go-only"], {"id": "V1", "op": "utxo_apply_basic", "tx_hex": "00", "utxos": [], "height": 1, "block_timestamp": 1, "expect_ok": True, "expect_fee": "1", "expect_utxo_count": 0}, _zero_envelope({"fee": "\ud800"}), "non-canonical decimal string: '\\ud800'"),
            ("bad_b64", ["--go-only"], {"id": "V1", "op": "rotation_native_create_suites", "height": 0, "rotation_descriptor": {}, "expect_ok": True, "expect_suite_ids": [1]}, _zero_envelope({"suite_ids": "\ud800"}), "invalid base64 string: '\\ud800'"),
            ("unknown_gate", ["--go-only", "--only-gates", "CV-\ud800"], ok_vec, None, "unknown gate(s): CV-\\ud800"),
        )
        for label, argv, vec, resp, needle in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / "CV-SURR.json").write_text(json.dumps({"gate": "CV-SURR", "vectors": [vec]}), encoding="utf-8")
                rc, out, build_fn = _capture_strict_utf8_main(argv, pathlib.Path(tmp), resp)
                self.assertEqual(rc, 1)
                self.assertIn(needle, out)
                self.assertIn("\\ud800", out)
                self.assertTrue(out.isascii())
                (build_fn.assert_not_called if resp is None else build_fn.assert_called_once)()
        self.assertEqual((runner._safe_text("extra_key"), runner._safe_text("CV-ТЕСТ"), runner._safe_text("expect_\ud800")), ("extra_key", "CV-ТЕСТ", "expect_\\ud800"))

    def test_go_only_nonfinite_request_fails_before_dispatch(self):
        raw_fixture = '{"gate": "CV-INFREQ", "vectors": [{"id": "V1", "op": "pow_check", "header_hex": 1e309, "target_hex": "00", "expect_ok": true}, {"id": "V2", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": true}]}'
        seen_reqs = []
        def fake_call(_tool_path, req):
            seen_reqs.append(deepcopy(req))
            return _zero_envelope({})
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "CV-INFREQ.json").write_text(raw_fixture, encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", side_effect=fake_call), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
        self.assertEqual(rc, 1)
        self.assertEqual(seen_reqs, [{"op": "pow_check", "header_hex": "00", "target_hex": "00"}])
        out = stdout.getvalue()
        self.assertIn("CV-INFREQ/V1: request build failed:", out)
        self.assertIn("CV-INFREQ/V1: missing from dispatched identities", out)
        self.assertIn("CV-INFREQ/V1: missing from completed identities", out)
        self.assertNotIn("CV-INFREQ/V1: dispatch failed", out)
        self.assertNotIn("CV-INFREQ/V2:", out)
        with self.assertRaises(RuntimeError) as cm:
            runner.call_tool(pathlib.Path("go-cli"), {"op": "pow_check", "header_hex": float("inf"), "target_hex": "00"})
        self.assertIn("tool request encode failed", str(cm.exception))

    def test_go_only_height_overflow_caught_as_request_build_failure(self):
        raw_fixture = '{"gate": "CV-OVF", "vectors": [{"id": "V1", "op": "tx_weight_and_stats", "tx_hex": "00", "height": 1e309, "expect_ok": false, "expect_err": "TX_ERR_PARSE"}, {"id": "V2", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": true}]}'
        seen_reqs = []
        def fake_call(_tool_path, req):
            seen_reqs.append(deepcopy(req))
            return _zero_envelope({})
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "CV-OVF.json").write_text(raw_fixture, encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", side_effect=fake_call), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
        self.assertEqual(rc, 1)
        self.assertEqual(seen_reqs, [{"op": "pow_check", "header_hex": "00", "target_hex": "00"}])
        out = stdout.getvalue()
        self.assertIn("CV-OVF/V1: request build failed:", out)
        self.assertIn("CV-OVF/V1: missing from dispatched identities", out)
        self.assertIn("CV-OVF/V1: missing from completed identities", out)
        self.assertNotIn("response validation failed", out)
        self.assertNotIn("CV-OVF/V2:", out)

    def test_call_tool_and_go_only_reject_overflowing_float_exponents(self):
        lf = _repo_fixtures_by_gate()["CV-NATIVE-ROTATION-DESCRIPTOR"]
        vec = _find_vector(lf, "NATIVE-ROT-DESC-01")
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "resp.bin"
            stub = _write_stub_script(tmp, "float_stub.py", f"import pathlib, sys\nsys.stdin.read()\nsys.stdout.buffer.write(pathlib.Path({str(out_path)!r}).read_bytes())\n")
            for label, tok in (("pos_inf", "1e309"), ("neg_inf", "-1e309")):
                with self.subTest(case=label):
                    out_path.write_bytes(f'{{"ok":false,"err":"descriptor-not-activated","diagnostics":{{"x":{tok}}},"weight":0,"anchor_bytes":0,"da_bytes":0}}\n'.encode("utf-8"))
                    dispatched, completed = [], []
                    ctx = runner.GoRunContext(lf.filename, lf.sha256, dispatched, completed)
                    probs, skipped = runner.normalize_validation_result(runner.validate_vector("CV-NATIVE-ROTATION-DESCRIPTOR", vec, stub, None, _vectors_by_id(lf), go_only=True, go_context=ctx))
                    self.assertFalse(skipped)
                    self.assertEqual((dispatched, completed), ([("CV-NATIVE-ROTATION-DESCRIPTOR", "NATIVE-ROT-DESC-01")], []))
                    _assert_problem(self, probs, "dispatch failed")
                    _assert_problem(self, probs, "non-finite JSON float")
            out_path.write_bytes(b'{"ok":false,"err":"descriptor-not-activated","diagnostics":{"x":1e308},"weight":0,"anchor_bytes":0,"da_bytes":0}\n')
            dispatched, completed = [], []
            ctx = runner.GoRunContext(lf.filename, lf.sha256, dispatched, completed)
            probs_ok, skipped_ok = runner.normalize_validation_result(runner.validate_vector("CV-NATIVE-ROTATION-DESCRIPTOR", vec, stub, None, _vectors_by_id(lf), go_only=True, go_context=ctx))
            self.assertFalse(skipped_ok)
            self.assertEqual((probs_ok, completed), ([], [("CV-NATIVE-ROTATION-DESCRIPTOR", "NATIVE-ROT-DESC-01")]))

    def test_go_only_rejects_non_canonical_request_keys_before_dispatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = pathlib.Path(tmp) / "calls.log"
            stub = _write_stub_script(tmp, "cap_stub.py", f"import json, sys\nreq = json.loads(sys.stdin.read())\nwith open({str(log_path)!r}, 'a', encoding='utf-8') as f:\n    f.write(req['op'] + '\\n')\nprint(json.dumps({{'ok': True, 'weight': 0, 'anchor_bytes': 0, 'da_bytes': 0}}))\n")
            bad_cases = (
                ("op_case", {"id": "CAP-OP", "op": "compact_chunk_count_cap", "chunk_count": 62, "Op": "timestamp_bounds", "expect_ok": True}, "request build failed: non-canonical request key: Op"),
                ("field_case", {"id": "CAP-CC", "op": "compact_chunk_count_cap", "Chunk_Count": 1, "expect_ok": True}, "request build failed: non-canonical request key: Chunk_Count"),
            )
            for label, vec, needle in bad_cases:
                with self.subTest(case=label):
                    dispatched, completed = [], []
                    ctx = runner.GoRunContext("CV-CAP.json", "00" * 32, dispatched, completed)
                    probs, skipped = runner.normalize_validation_result(runner.validate_vector("CV-CAP", vec, stub, None, {vec["id"]: vec}, go_only=True, go_context=ctx))
                    self.assertFalse(skipped)
                    self.assertEqual((dispatched, completed), ([], []))
                    self.assertFalse(log_path.exists())
                    _assert_problem(self, probs, needle)
            ok_vec = {"id": "CAP-OK", "op": "compact_chunk_count_cap", "chunk_count": 62, "expect_ok": True}
            dispatched, completed = [], []
            ctx = runner.GoRunContext("CV-CAP.json", "00" * 32, dispatched, completed)
            probs_ok, skipped_ok = runner.normalize_validation_result(runner.validate_vector("CV-CAP", ok_vec, stub, None, {"CAP-OK": ok_vec}, go_only=True, go_context=ctx))
            self.assertFalse(skipped_ok)
            self.assertEqual((probs_ok, dispatched, completed), ([], [("CV-CAP", "CAP-OK")], [("CV-CAP", "CAP-OK")]))
            self.assertEqual(log_path.read_text(encoding="utf-8").splitlines(), ["compact_chunk_count_cap"])

    def test_go_only_rejects_non_string_hex_and_cli_boundary_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker, out_path = pathlib.Path(tmp) / "invoked.marker", pathlib.Path(tmp) / "resp.json"
            stub = _write_stub_script(tmp, "hex_stub.py", f"import pathlib, sys\nsys.stdin.read()\npathlib.Path({str(marker)!r}).write_text('called', encoding='utf-8')\nsys.stdout.buffer.write(pathlib.Path({str(out_path)!r}).read_bytes())\n")
            bad_hex = {"id": "POW-INT", "op": "pow_check", "header_hex": 123, "target_hex": "00", "expect_ok": False, "expect_err": "bad request: json: cannot unmarshal number"}
            dispatched, completed = [], []
            ctx = runner.GoRunContext("CV-HEX.json", "00" * 32, dispatched, completed)
            probs, skipped = runner.normalize_validation_result(runner.validate_vector("CV-HEX", bad_hex, stub, None, {"POW-INT": bad_hex}, go_only=True, go_context=ctx))
            self.assertFalse(skipped)
            self.assertEqual((dispatched, completed), ([], []))
            self.assertFalse(marker.exists())
            _assert_problem(self, probs, "request build failed: header_hex must be string, got int")
            out_path.write_text(json.dumps({"ok": False, "err": "bad header", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}) + "\n", encoding="utf-8")
            valid_ref = {"id": "POW-ZZ", "op": "pow_check", "header_hex": "zz", "target_hex": "00", "expect_ok": False, "expect_err": "bad header"}
            dispatched, completed = [], []
            ctx = runner.GoRunContext("CV-HEX.json", "00" * 32, dispatched, completed)
            probs_ok, skipped_ok = runner.normalize_validation_result(runner.validate_vector("CV-HEX", valid_ref, stub, None, {"POW-ZZ": valid_ref}, go_only=True, go_context=ctx))
            self.assertFalse(skipped_ok)
            self.assertEqual((probs_ok, dispatched, completed), ([], [("CV-HEX", "POW-ZZ")], [("CV-HEX", "POW-ZZ")]))
            self.assertTrue(marker.exists())
            for label, err_msg in (("bad_request", "bad request: cannot unmarshal"), ("unknown_op", "unknown op")):
                with self.subTest(case=label):
                    resp_obj = {"ok": False, "err": err_msg, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
                    out_path.write_text(json.dumps(resp_obj) + "\n", encoding="utf-8")
                    vec = {"id": f"POW-{label}", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": False, "expect_err": err_msg}
                    dispatched, completed = [], []
                    ctx = runner.GoRunContext("CV-HEX.json", "00" * 32, dispatched, completed)
                    probs_b, skipped_b = runner.normalize_validation_result(runner.validate_vector("CV-HEX", vec, stub, None, {vec["id"]: vec}, go_only=True, go_context=ctx))
                    self.assertFalse(skipped_b)
                    self.assertEqual((dispatched, completed), ([("CV-HEX", vec["id"])], []))
                    _assert_problem(self, probs_b, "Go CLI request boundary error")
                    _assert_problem(self, runner.validate_go_response("CV-HEX", vec["id"], resp_obj, runner.GoExpectation(False, err_msg, ())), "Go CLI request boundary error")

    def test_go_only_strict_ascii_diagnostics_escape_unicode_without_altering_inventory(self):
        vec = {"id": "id-\u2713", "op": "pow_check", "header_hex": "00", "target_hex": "00", "expect_ok": True}
        bad_resp = {"ok": False, "err": "bad", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            (tmp_dir / "CV-UNI.json").write_text(json.dumps({"gate": "CV-UNI", "vectors": [vec]}, ensure_ascii=False), encoding="utf-8")
            loaded = runner.load_go_fixtures(tmp_dir)
            _sel, planned, sel_errs = runner._select_go_fixtures(loaded, None)
            self.assertEqual((sel_errs, planned), ([], [("CV-UNI", "id-\u2713")]))
            self.assertEqual(runner.inventory_pairs_sha256(planned), hashlib.sha256("CV-UNI\tid-\u2713\n".encode("utf-8")).hexdigest())
            rc_asc, out_asc, _b = _capture_strict_utf8_main(["--go-only"], tmp_dir, bad_resp, encoding="ascii")
            self.assertEqual(rc_asc, 1)
            self.assertIn("id-\\u2713", out_asc)
            self.assertTrue(out_asc.isascii())
            rc_u8, out_u8, _b = _capture_strict_utf8_main(["--go-only"], tmp_dir, bad_resp, encoding="utf-8")
            self.assertEqual(rc_u8, 1)
            self.assertIn("id-\u2713", out_u8)
            rc_sel, out_sel, build_sel = _capture_strict_utf8_main(["--go-only", "--only-gates", "CV-\u2713"], tmp_dir, None, encoding="ascii")
            self.assertEqual(rc_sel, 1)
            self.assertIn("unknown gate(s): CV-\\u2713", out_sel)
            build_sel.assert_not_called()
            rc_bld, out_bld, _b = _capture_strict_utf8_main(["--go-only"], tmp_dir, None, encoding="ascii", build_side_effect=RuntimeError("go build failed \u2713"))
            self.assertEqual(rc_bld, 1)
            self.assertIn("FAIL build: go build failed \\u2713", out_bld)
            (tmp_dir / "CV-UNI.json").write_text('{"gate":"CV-UNI","vectors":[{"\u2713":1,"\u2713":2}]}', encoding="utf-8")
            rc_ld, out_ld, build_ld = _capture_strict_utf8_main(["--go-only"], tmp_dir, None, encoding="ascii")
            self.assertEqual(rc_ld, 1)
            self.assertIn("FAIL fixture load: duplicate JSON key: \\u2713", out_ld)
            build_ld.assert_not_called()
        raw_err = io.BytesIO()
        err_stream = io.TextIOWrapper(raw_err, encoding="ascii", errors="strict")
        with mock.patch("sys.stderr", err_stream):
            with self.assertRaises(SystemExit) as cm:
                runner._validate_go_only_flag_tokens(runner.argparse.ArgumentParser(prog="run_cv_bundle.py"), ["--go-only", "--bad-\u2713"])
            err_stream.flush()
            err_stream.detach()
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("--bad-\\u2713", raw_err.getvalue().decode("ascii"))
        self.assertEqual(runner._safe_stream_text("id-\u2713", mock.Mock(encoding="no-such-codec")), "id-\\u2713")


class GoProfileSourceBindingAndExpectationTests(_GoProfileTestCase):
    def test_parse_tx_supplement_checks_exact_consumed_txid_and_wtxid(self):
        fixtures = _repo_fixtures_by_gate()
        lf = fixtures["CV-CANONICAL-INVARIANT"]
        good = _zero_envelope({"consumed": 50022, "txid": "d205b2f6296a4cc1e4ec65d1b80309ed98d3a1c03d241c675ff761c6a4502bc0", "wtxid": "1f212a9c463bc752002a1e31c7a78a11882780744b5e602157b14d222c403ebe"})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-CI-04", good)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-CANONICAL-INVARIANT", "CV-CI-04")])
        short = dict(good, consumed=50021)
        probs_bad, _s, _d, comp_bad, _r = _run_single_go_vector(lf, "CV-CI-04", short)
        self.assertEqual(comp_bad, [])
        _assert_problem(self, probs_bad, "consumed expected=50022 got=50021")
        probs_p16, _s, _d, comp_p16, _r = _run_single_go_vector(fixtures["CV-PARSE"], "PARSE-16", good)
        self.assertEqual(probs_p16, [])
        self.assertEqual(comp_p16, [("CV-PARSE", "PARSE-16")])

    def test_fork_choice_supplement_checks_exact_chainwork_for_winner(self):
        lf = _repo_fixtures_by_gate()["CV-FORK-CHOICE"]
        good = _zero_envelope({"winner": "heavy", "chainwork": "0x10"})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-FC-SHORT-HEAVY-BEATS-LONG-LIGHT", good)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-FORK-CHOICE", "CV-FC-SHORT-HEAVY-BEATS-LONG-LIGHT")])
        wrong_work = _zero_envelope({"winner": "heavy", "chainwork": "0x8"})
        probs_bad, _s, _d, comp_bad, _r = _run_single_go_vector(lf, "CV-FC-SHORT-HEAVY-BEATS-LONG-LIGHT", wrong_work)
        self.assertEqual(comp_bad, [])
        _assert_problem(self, probs_bad, "chainwork expected='0x10' got='0x8'")

    def test_connect_block_digest_rejects_genesis_and_wrong_64hex(self):
        fixtures = _repo_fixtures_by_gate()
        lf_chain = fixtures["CV-DEVNET-CHAIN"]
        good_chain = _zero_envelope({"utxo_count": 2, "already_generated": "0", "already_generated_n1": "4673004150", "digest": DEVNET_CHAIN_01_DIGEST})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf_chain, "DEVNET-CHAIN-01", good_chain)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-DEVNET-CHAIN", "DEVNET-CHAIN-01")])
        for bad_digest in (GENESIS_DIGEST, "00" * 32):
            with self.subTest(digest=bad_digest):
                bad_resp = dict(good_chain, digest=bad_digest)
                probs_bad, _s, _d, comp_bad, _r = _run_single_go_vector(lf_chain, "DEVNET-CHAIN-01", bad_resp)
                self.assertEqual(comp_bad, [])
                _assert_problem(self, probs_bad, "digest expected=")
        good_gen = _zero_envelope({"utxo_count": 1, "already_generated": "0", "already_generated_n1": "0", "digest": GENESIS_DIGEST})
        probs_g, _s, _d, comp_g, _r = _run_single_go_vector(fixtures["CV-DEVNET-GENESIS"], "DEVNET-GENESIS-01", good_gen)
        self.assertEqual(probs_g, [])
        self.assertEqual(comp_g, [("CV-DEVNET-GENESIS", "DEVNET-GENESIS-01")])
        for key in ("already_generated", "already_generated_n1"):
            with self.subTest(missing=key):
                miss = dict(good_gen)
                miss.pop(key)
                probs_m, _s, _d, comp_m, _r = _run_single_go_vector(fixtures["CV-DEVNET-GENESIS"], "DEVNET-GENESIS-01", miss)
                self.assertEqual(comp_m, [])
                _assert_problem(self, probs_m, f"missing required {key}")

    def test_historical_block_hash_supplement_rejects_changed_hash(self):
        fixtures = _repo_fixtures_by_gate()
        lf_da = fixtures["CV-DA-INTEGRITY"]
        good = _zero_envelope({"block_hash": "ed8fcb744b285b0706f0bddba0da726234cbaa7b69d720d8ad96b2584cc4d987"})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf_da, "CV-DA-01", good)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-DA-INTEGRITY", "CV-DA-01")])
        bad = _zero_envelope({"block_hash": "ff" * 32})
        probs_bad, _s, _d, comp_bad, _r = _run_single_go_vector(lf_da, "CV-DA-01", bad)
        self.assertEqual(comp_bad, [])
        _assert_problem(self, probs_bad, "block_hash expected=")
        extra_cases = (("extra_key", dict(good, extra_key=1), "unexpected key extra_key"), ("diagnostics", dict(good, diagnostics={"x": 1}), "unexpected key diagnostics"), ("nonzero_weight", dict(good, weight=999), "unexpected non-zero weight=999"), ("bool_weight", dict(good, weight=False), "unexpected non-zero weight=False"))
        for label, payload, needle in extra_cases:
            with self.subTest(case=label):
                probs_x, _s, _d, comp_x, _r = _run_single_go_vector(lf_da, "CV-DA-01", payload)
                self.assertEqual(comp_x, [])
                _assert_problem(self, probs_x, needle)

    def test_stale_supplement_source_sha256_blocks_reuse_before_build(self):
        cases = (
            ("sha256_drift", "CV-PARSE", "CV-PARSE.json", "CV-PARSE.json", b"\n"), ("sha256_drift", "CV-WEIGHT", "CV-WEIGHT.json", "CV-WEIGHT.json", b"\n"),
            ("filename_mismatch", "CV-PARSE", "CV-PARSE.json", "CV-PARSE-COPY.json", b""), ("filename_mismatch", "CV-WEIGHT", "CV-WEIGHT.json", "CV-WEIGHT-COPY.json", b""),
        )
        for kind, gate, src_name, dst_name, suffix in cases:
            src = runner.FIXTURES_DIR / src_name
            with self.subTest(kind=kind, gate=gate), tempfile.TemporaryDirectory() as tmp:
                (pathlib.Path(tmp) / dst_name).write_bytes(src.read_bytes() + suffix)
                with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                    rc = runner.main(["--go-only", "--only-gates", gate])
                self.assertEqual(rc, 1)
                self.assertIn("source binding mismatch", stdout.getvalue())
                if not suffix:
                    self.assertIn(f"got={dst_name}@{runner.GO_REVIEW_INVENTORY_SHA256[src_name]}", stdout.getvalue())
                build_fn.assert_not_called()

    def test_fixture_without_supplement_is_not_blocked_by_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom = pathlib.Path(tmp) / "CV-CUSTOM.json"
            custom_vec = {"id": "C-1", "op": "block_hash", "header_hex": "00", "expect_ok": True, "expect_block_hash": "aa" * 32}
            custom.write_text(json.dumps({"gate": "CV-CUSTOM", "vectors": [custom_vec]}), encoding="utf-8")
            loaded = runner.load_go_fixtures(pathlib.Path(tmp))
            exp, probs = runner.resolve_go_expectation("CV-CUSTOM", loaded[0].data["vectors"][0], loaded[0].filename, loaded[0].sha256)
            self.assertEqual(probs, [])
            self.assertIsNotNone(exp)
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", return_value=_zero_envelope({"block_hash": "aa" * 32})) as call_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
            self.assertEqual(rc, 0)
            self.assertEqual(stdout.getvalue(), f"PASS: 1 vectors (go-only, sha256={runner.inventory_pairs_sha256([('CV-CUSTOM', 'C-1')])})\n")
            call_fn.assert_called_once()

    def test_unsupported_expectation_and_conflicting_aliases_fail(self):
        base = {"id": "X1", "op": "block_hash", "header_hex": "00", "expect_ok": True, "expect_block_hash": "aa" * 32, "expect_unknown_key": 1}
        exp, probs = runner.resolve_go_expectation("CV-X", base, "CV-X.json", "00" * 32)
        self.assertIsNone(exp)
        _assert_problem(self, probs, "unsupported expectation key expect_unknown_key")
        conflict_fix = {"id": "X2", "op": "compact_state_machine", "expect_ok": True, "expect_final_state": "C", "expect_state": "C"}
        exp2, probs2 = runner.resolve_go_expectation("CV-X", conflict_fix, "CV-X.json", "00" * 32)
        self.assertIsNone(exp2)
        _assert_problem(self, probs2, "conflicting alias keys")
        fixtures = _repo_fixtures_by_gate()
        self.assertEqual(_run_single_go_vector(fixtures["CV-COMPACT"], "CV-C-01", _zero_envelope({"digest": "b50c6fb86b2f"}))[0], [])
        conflict_resp = _zero_envelope({"short_id": "b50c6fb86b2f", "digest": "b50c6fb86b2f"})
        probs3, _s, _d, comp3, _r = _run_single_go_vector(fixtures["CV-COMPACT"], "CV-C-01", conflict_resp)
        self.assertEqual(comp3, [])
        _assert_problem(self, probs3, "conflicting alias keys short_id and digest")
        lf_od = fixtures["CV-OUTPUT-DESCRIPTOR"]
        od01 = "00002401aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabbccddee"
        self.assertEqual(_run_single_go_vector(lf_od, "CV-OD-01", _zero_envelope({"descriptor_hex": od01}))[0], [])
        self.assertEqual(_run_single_go_vector(lf_od, "CV-OD-01", _zero_envelope({"digest": od01}))[0], [])
        _assert_problem(self, _run_single_go_vector(lf_od, "CV-OD-01", _zero_envelope({"descriptor_hex": od01, "digest": od01}))[0], "conflicting alias keys descriptor_hex and digest")

    def test_resolve_and_validate_preserve_input_dicts(self):
        fixtures = _repo_fixtures_by_gate()
        lf_r, lf_od = fixtures["CV-REPLAY"], fixtures["CV-OUTPUT-DESCRIPTOR"]
        vec_rp = _find_vector(lf_r, "CV-RP-03")
        vec_rp["expect_duplicates"] = [22, 21]
        resp_rp = {"ok": False, "err": "TX_ERR_NONCE_REPLAY", "duplicates": [22, 21], "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        vec_od = _find_vector(lf_od, "CV-OD-01")
        self.assertNotIn("expect_ok", vec_od)
        resp_od = _zero_envelope({"descriptor_hex": vec_od["expected_hex"]})
        for lf, vec, resp in ((lf_r, vec_rp, resp_rp), (lf_od, vec_od, resp_od)):
            gate, vid = lf.data["gate"], vec["id"]
            vec_snap, resp_snap = deepcopy(vec), deepcopy(resp)
            with self.subTest(gate=gate, vid=vid):
                exp, probs_exp = runner.resolve_go_expectation(gate, vec, lf.filename, lf.sha256)
                self.assertEqual(probs_exp, [])
                self.assertIsNotNone(exp)
                self.assertEqual(vec, vec_snap)
                self.assertEqual(runner.validate_go_response(gate, vid, resp, exp), [])
                self.assertEqual(resp, resp_snap)
                ctx = runner.GoRunContext(lf.filename, lf.sha256, [], [])
                with mock.patch.object(runner, "call_tool", return_value=resp):
                    probs_v, skipped = runner.normalize_validation_result(runner.validate_vector(gate, vec, pathlib.Path("go-cli"), None, _vectors_by_id(lf), go_only=True, go_context=ctx))
                self.assertFalse(skipped)
                self.assertEqual(probs_v, [])
                self.assertEqual(ctx.completed, [(gate, vid)])
                self.assertEqual(vec, vec_snap)
                self.assertEqual(resp, resp_snap)


class GoProfileMempoolAndPolicyTests(_GoProfileTestCase):
    def test_relay_metadata_02_controlled_override_fails_required_fee(self):
        baseline_trace, override_trace = [], []
        with mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", side_effect=_make_mempool_tool_spy(baseline_trace)), mock.patch("sys.stdout", new_callable=io.StringIO) as out_base:
            rc_base = runner.main(["--go-only", "--only-gates", "CV-MEMPOOL"])
        self.assertEqual(rc_base, 0)
        pairs = [("CV-MEMPOOL", v["id"]) for v in _repo_fixtures_by_gate()["CV-MEMPOOL"].data["vectors"]]
        self.assertEqual(out_base.getvalue(), f"PASS: 12 vectors (go-only, sha256={runner.inventory_pairs_sha256(pairs)})\n")
        controlled = _override_relay_02_required_fee(runner.resolve_go_expectation)
        with mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "resolve_go_expectation", side_effect=controlled), mock.patch.object(runner, "call_tool", side_effect=_make_mempool_tool_spy(override_trace)), mock.patch("sys.stdout", new_callable=io.StringIO) as out_ovr:
            rc_ovr = runner.main(["--go-only", "--only-gates", "CV-MEMPOOL"])
        self.assertEqual(rc_ovr, 1)
        self.assertEqual(override_trace, baseline_trace)
        self.assertIn(f"CV-MEMPOOL/{RELAY_02_ID}: required_fee expected=15659 got=15658", out_ovr.getvalue())

    def test_da_fee_floor_01_and_12_and_absent_fee_cases(self):
        lf = _repo_fixtures_by_gate()["CV-DA-FEE-FLOOR"]
        da01 = _zero_envelope({"admit": True, "admit_class": "accepted", "da_bytes": 10, "da_fee_floor": 2000, "da_required_fee": 2000, "da_surcharge": 0, "dominant_floor": "da", "fee": "2000", "relay_fee_floor": 1128, "required_fee": 2000, "weight": 1128})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-01-DA-EXACT", da01)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-DA-FEE-FLOOR", "CV-DA-FEE-FLOOR-01-DA-EXACT")])
        probs_err, _s, _d, comp_err, _r = _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-01-DA-EXACT", dict(da01, err="TX_ERR_PARSE"))
        self.assertEqual(comp_err, [])
        _assert_problem(self, probs_err, "err must be absent")
        da12 = _zero_envelope({"admit_class": "unavailable", "da_bytes": 10, "da_fee_floor": 10, "da_required_fee": 10, "da_surcharge": 0, "dominant_floor": "relay", "fee": "18446744073709551615", "reject_reason": "MEMPOOL_FEE_BELOW_ROLLING_MINIMUM", "required_fee": 10, "weight": 1128})
        probs12, _s, _d, comp12, _r = _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-12-RELAY-FLOOR-OVERFLOW", da12)
        self.assertEqual(probs12, [])
        self.assertEqual(comp12, [("CV-DA-FEE-FLOOR", "CV-DA-FEE-FLOOR-12-RELAY-FLOOR-OVERFLOW")])
        probs12_bad, _s, _d, _c, _r = _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-12-RELAY-FLOOR-OVERFLOW", dict(da12, required_fee="10"))
        _assert_problem(self, probs12_bad, "required_fee expected u64")
        da17 = _zero_envelope({"admit": True, "admit_class": "accepted", "da_bytes": 10, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "none", "relay_fee_floor": 0, "required_fee": 0, "weight": 1128})
        self.assertEqual(_run_single_go_vector(lf, "CV-DA-FEE-FLOOR-17-DA-ZERO-REQUIRED-SKIPS-FEE", da17)[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-17-DA-ZERO-REQUIRED-SKIPS-FEE", dict(da17, fee="0"))[0], "fee must be absent")
        _assert_problem(self, _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-17-DA-ZERO-REQUIRED-SKIPS-FEE", dict(da17, wire_bytes=10))[0], "wire_bytes must be absent")
        for key in ("da_surcharge", "relay_fee_floor", "required_fee"):
            miss = dict(da17)
            miss.pop(key)
            _assert_problem(self, _run_single_go_vector(lf, "CV-DA-FEE-FLOOR-17-DA-ZERO-REQUIRED-SKIPS-FEE", miss)[0], f"missing required {key}")

    def test_relay_metadata_04_requires_pointers_and_rejects_spurious_admit(self):
        lf = _repo_fixtures_by_gate()["CV-MEMPOOL"]
        valid = _relay_04_valid_resp()
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, RELAY_04_ID, valid)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-MEMPOOL", RELAY_04_ID)])
        for missing_key in ("mutated", "pool_len_before", "pool_len_after", "duplicate_conflict_capacity_checked"):
            with self.subTest(missing=missing_key):
                truncated = dict(valid)
                truncated.pop(missing_key)
                p_miss, _s, _d, c_miss, _r = _run_single_go_vector(lf, RELAY_04_ID, truncated)
                self.assertEqual(c_miss, [])
                _assert_problem(self, p_miss, f"missing required {missing_key}")
        for bad_admit in (False, True, None):
            with self.subTest(admit=bad_admit):
                p_adm, _s, _d, c_adm, _r = _run_single_go_vector(lf, RELAY_04_ID, dict(valid, admit=bad_admit))
                self.assertEqual(c_adm, [])
                _assert_problem(self, p_adm, "admit must be absent")

    def test_relay_metadata_05_requires_explicit_policy_err_on_ok_true(self):
        lf = _repo_fixtures_by_gate()["CV-MEMPOOL"]
        good = _zero_envelope({"policy_entrypoint": "mempool_relay_metadata", "mutation_checked": True, "mutated": False, "pool_len_before": 0, "pool_len_after": 0, "duplicate_conflict_capacity_checked": False, "admit_class": "rejected", "da_bytes": 0, "da_fee_floor": 0, "da_required_fee": 0, "da_surcharge": 0, "dominant_floor": "relay", "err": "CORE_SIMPLICITY output pre-ACTIVE", "fee": "900000", "relay_fee_floor": 418, "required_fee": 418, "weight": 418, "wire_bytes": 106})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, RELAY_05_ID, good)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-MEMPOOL", RELAY_05_ID)])
        no_err = dict(good)
        no_err.pop("err")
        probs_bad, _s, _d, comp_bad, _r = _run_single_go_vector(lf, RELAY_05_ID, no_err)
        self.assertEqual(comp_bad, [])
        _assert_problem(self, probs_bad, "missing required err")

    def test_no_mutation_consistency_rejects_conflicting_fields(self):
        lf = _repo_fixtures_by_gate()["CV-MEMPOOL"]
        base = _find_vector(lf, RELAY_04_ID)
        cases = (
            ("mutated_true", {"expect_mutated": True}, "expect_no_mutation conflicts with expect_mutated"),
            ("mutation_checked_false", {"expect_mutation_checked": False}, "expect_no_mutation requires expect_mutation_checked=true"),
            ("pool_len_before_nonzero", {"expect_pool_len_before": 1}, "expect_no_mutation requires zero pool lengths"),
            ("pool_len_after_nonzero", {"expect_pool_len_after": 1}, "expect_no_mutation requires zero pool lengths"),
        )
        for label, patch, needle in cases:
            with self.subTest(case=label):
                exp, probs = runner.resolve_go_expectation("CV-MEMPOOL", {**base, **patch}, lf.filename, lf.sha256)
                self.assertIsNone(exp)
                _assert_problem(self, probs, needle)

    def test_strict_typing_rejects_bool_int_coercion_and_null(self):
        lf = _repo_fixtures_by_gate()["CV-MEMPOOL"]
        valid = _relay_04_valid_resp()
        bad_variants = [
            ("ok_int", dict(valid, ok=0), "ok expected bool"),
            ("mutated_zero", dict(valid, mutated=0), "mutated expected bool"),
            ("mutated_null", dict(valid, mutated=None), "mutated expected bool"),
            ("pool_len_bool", dict(valid, pool_len_before=False), "pool_len_before expected int"),
        ]
        for label, payload, needle in bad_variants:
            with self.subTest(case=label):
                probs, _s, _d, comp, _r = _run_single_go_vector(lf, RELAY_04_ID, payload)
                self.assertEqual(comp, [])
                _assert_problem(self, probs, needle)

    def test_ok_field_presence_and_outcome_direction_refusals(self):
        fixtures = _repo_fixtures_by_gate()
        lf_pow = fixtures["CV-POW"]
        self.assertEqual(_run_single_go_vector(lf_pow, "POW-05", _zero_envelope({}))[0], [])
        cases = (
            (lf_pow, "POW-05", {"weight": 0, "anchor_bytes": 0, "da_bytes": 0}, "missing required ok"),
            (lf_pow, "POW-05", {"ok": False, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}, "ok expected=True got=False"),
            (fixtures["CV-HTLC-ORDERING"], "CV-H-Ordering", {"ok": True, "err": "TX_ERR_SIG_ALG_INVALID", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}, "ok expected=False got=True"),
        )
        for lf, vid, payload, needle in cases:
            with self.subTest(vid=vid, needle=needle):
                probs, _s, _d, comp, _r = _run_single_go_vector(lf, vid, payload)
                self.assertEqual(comp, [])
                _assert_problem(self, probs, needle)

    def test_process_exit_and_malformed_json_outrank_comparison(self):
        lf = _repo_fixtures_by_gate()["CV-POW"]
        vector = _find_vector(lf, "POW-04")
        with tempfile.TemporaryDirectory() as tmp:
            bad_exit = _write_stub_script(tmp, "fail_rc.py", "import sys\nsys.stdout.write('{\"ok\":true,\"block_hash\":\"6df1cafaee3b81e81e298bc474b514cf8f4ba09e36f527a2d715957dd3360fff\"}\\n')\nsys.exit(7)\n")
            bad_json = _write_stub_script(tmp, "bad_json.py", "print('{not-json')\n")
            non_obj = _write_stub_script(tmp, "list_json.py", "print('[]')\n")
            for label, cli_path, needle in (("nonzero_exit", bad_exit, "dispatch failed"), ("bad_json", bad_json, "dispatch failed"), ("list_json", non_obj, "response must be JSON object")):
                with self.subTest(case=label):
                    dispatched, completed = [], []
                    ctx = runner.GoRunContext(lf.filename, lf.sha256, dispatched, completed)
                    probs, skipped = runner.normalize_validation_result(runner.validate_vector("CV-POW", vector, cli_path, None, _vectors_by_id(lf), go_only=True, go_context=ctx))
                    self.assertFalse(skipped)
                    self.assertEqual(dispatched, [("CV-POW", "POW-04")])
                    self.assertEqual(completed, [])
                    _assert_problem(self, probs, needle)

    def test_oversized_json_integer_and_safe_repr_validation(self):
        lf = _repo_fixtures_by_gate()["CV-POW"]
        vector, huge = _find_vector(lf, "POW-04"), 10**4301
        exp_f = runner.GoExpectation(True, None, (runner.GoFieldSpec("fill_pct", "float", 93.75, "required"),))
        exp_w = runner.GoExpectation(True, None, (runner.GoFieldSpec("weight", "u64", 1, "required"),))
        exp_l = runner.GoExpectation(True, None, (runner.GoFieldSpec("invalid_indices", "list_int_ordered", [0], "required"),))
        def _run_huge(stub, capped):
            dispatched, completed = [], []
            ctx = runner.GoRunContext(lf.filename, lf.sha256, dispatched, completed)
            probs, skipped = runner.normalize_validation_result(runner.validate_vector("CV-POW", vector, stub, None, _vectors_by_id(lf), go_only=True, go_context=ctx))
            self.assertFalse(skipped)
            self.assertEqual((dispatched, completed), ([("CV-POW", "POW-04")], []))
            self.assertTrue(probs)
            with mock.patch.object(runner, "build_go_tool", return_value=stub), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only", "--only-gates", "CV-POW"])
            out = stdout.getvalue()
            self.assertEqual(rc, 1)
            self.assertNotIn("PASS:", out)
            if capped:
                _assert_problem(self, probs, "dispatch failed")
                self.assertIn("dispatch failed", out)
                self.assertNotIn("request build failed", out)
            _assert_problem(self, runner.validate_go_response("CV-T", "BIG-FLT", {"ok": True, "fill_pct": huge}, exp_f), "expected finite number, got <int bit_length=" if capped else "expected finite number")
            _assert_problem(self, runner.validate_go_response("CV-T", "BIG-U64", {"ok": True, "weight": huge}, exp_w), "out of uint64 range: <int bit_length=" if capped else "out of uint64 range")
            _assert_problem(self, runner.validate_go_response("CV-T", "BIG-LST", {"ok": True, "invalid_indices": [huge]}, exp_l), "got=<list>" if capped else "invalid_indices expected=")
        with tempfile.TemporaryDirectory() as tmp:
            huge_stub = _write_stub_script(tmp, "huge_int.py", "import sys\nsys.stdout.write('{\"ok\":true,\"weight\":' + '9' * 4301 + '}\\n')\n")
            if _HAS_INT_DIGIT_LIMIT:
                _run_huge(huge_stub, True)
                prev = sys.get_int_max_str_digits()
                sys.set_int_max_str_digits(0)
                try:
                    _run_huge(huge_stub, False)
                finally:
                    sys.set_int_max_str_digits(prev)
            else:
                _run_huge(huge_stub, False)


class GoProfileOperationsAndRefusalsTests(_GoProfileTestCase):
    def test_u128_exact_boundaries_and_adjacent_float_rounding_rejection(self):
        fixtures = _repo_fixtures_by_gate()
        lf = fixtures["CV-SUBSIDY"]
        good = _sub_u128_01_valid_resp()
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-SUB-U128-01", good)
        self.assertEqual(probs, [])
        self.assertEqual(comp, [("CV-SUBSIDY", "CV-SUB-U128-01")])
        adjacent = dict(good, sum_fees="18446744073709551617")
        probs_adj, _s, _d, comp_adj, _r = _run_single_go_vector(lf, "CV-SUB-U128-01", adjacent)
        self.assertEqual(comp_adj, [])
        self.assertEqual(probs_adj[0], "CV-SUBSIDY/CV-SUB-U128-01: sum_fees expected=18446744073709551616 got=18446744073709551617")
        no_fees = dict(good)
        no_fees.pop("sum_fees")
        _assert_problem(self, _run_single_go_vector(lf, "CV-SUB-U128-01", no_fees)[0], "missing required sum_fees")
        lf_u = fixtures["CV-UTXO-BASIC"]
        self.assertEqual(_run_single_go_vector(lf_u, "CV-U-FEE-U128-01", _zero_envelope({"fee": "18446744073709551616"}))[0], [])
        _assert_problem(self, _run_single_go_vector(lf_u, "CV-U-FEE-U128-01", _zero_envelope({"fee": "18446744073709551616", "utxo_count": 0}))[0], "utxo_count must be absent")

    def test_u128_canonical_string_domain_and_rejection_tokens(self):
        valid_vals = (0, 1, runner.MAX_U64, runner.MAX_U64 + 1, runner.MAX_U128)
        for val in valid_vals:
            with self.subTest(valid_val=val):
                exp = runner.GoExpectation(True, None, (runner.GoFieldSpec("already_generated", "u128_str", val, "required"),))
                self.assertEqual(runner.validate_go_response("CV-T", "U1", {"ok": True, "already_generated": str(val)}, exp), [])
        bad_tokens = ("-1", str(runner.MAX_U128 + 1), "01", "+1", " 1", "1.0", 1, 1.5, True, None)
        exp_one = runner.GoExpectation(True, None, (runner.GoFieldSpec("already_generated", "u128_str", 1, "required"),))
        for tok in bad_tokens:
            with self.subTest(bad_tok=tok):
                probs = runner.validate_go_response("CV-T", "U2", {"ok": True, "already_generated": tok}, exp_one)
                self.assertTrue(probs, f"expected rejection for {tok!r}")
        exp_zero_omit = runner.GoExpectation(True, None, (runner.GoFieldSpec("sum_fees", "u128_str", 0, "omit_zero"),))
        self.assertEqual(runner.validate_go_response("CV-T", "U3", {"ok": True}, exp_zero_omit), [])
        self.assertTrue(runner.validate_go_response("CV-T", "U3", {"ok": True, "sum_fees": "0"}, exp_zero_omit))

    def test_u128_oversized_decimal_rejected_before_int_conversion(self):
        oversized = "9" * 4301
        lf = _repo_fixtures_by_gate()["CV-SUBSIDY"]
        bad_resp = dict(_sub_u128_01_valid_resp(), sum_fees=oversized)
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-SUB-U128-01", bad_resp)
        self.assertEqual(comp, [])
        _assert_problem(self, probs, "CV-SUBSIDY/CV-SUB-U128-01: sum_fees exceeds u128:")
        self.assertFalse(any("request build failed" in item for item in probs))
        with mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", return_value=bad_resp), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc_exec = runner.main(["--go-only", "--only-gates", "CV-SUBSIDY"])
        self.assertEqual(rc_exec, 1)
        out_exec = stdout.getvalue()
        self.assertIn("CV-SUBSIDY/CV-SUB-U128-01: sum_fees exceeds u128:", out_exec)
        self.assertNotIn("CV-SUBSIDY/CV-SUB-U128-01: request build failed", out_exec)
        vec = {"id": "OVF-1", "op": "connect_block_basic", "expect_ok": True, "expect_sum_fees": oversized, "expect_utxo_count": 1, "expect_already_generated": "0", "expect_already_generated_n1": "0", "expect_digest": "00" * 32}
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "CV-U128-OVF.json").write_text(json.dumps({"gate": "CV-U128-OVF", "vectors": [vec]}), encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
        self.assertEqual(rc, 1)
        self.assertIn("CV-U128-OVF/OVF-1: sum_fees: value exceeds u128:", stdout.getvalue())
        build_fn.assert_not_called()

    def test_telemetry_validation_order_htlc_and_replay_refusals(self):
        fixtures = _repo_fixtures_by_gate()
        c23 = {"ok": False, "err": "missing telemetry fields", "missing_fields": ["peer_quality_score", "recovery_success_rate"], "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(fixtures["CV-COMPACT"], "CV-C-23", c23)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-COMPACT"], "CV-C-23", dict(c23, missing_fields=["peer_quality_score"]))[0], "missing_fields expected=")
        vo02 = {"ok": False, "err": "BLOCK_ERR_TARGET_INVALID", "first_err": "BLOCK_ERR_TARGET_INVALID", "evaluated": ["parse", "target_range"], "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(fixtures["CV-VALIDATION-ORDER"], "CV-VO-02", vo02)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-VALIDATION-ORDER"], "CV-VO-02", dict(vo02, err="BLOCK_ERR_PARSE"))[0], "err expected='BLOCK_ERR_TARGET_INVALID'")
        _assert_problem(self, _run_single_go_vector(fixtures["CV-VALIDATION-ORDER"], "CV-VO-02", dict(vo02, evaluated=["target_range", "parse"]))[0], "evaluated expected=['parse', 'target_range']")
        probs_fe, _s, _d, comp_fe, _r = _run_single_go_vector(fixtures["CV-VALIDATION-ORDER"], "CV-VO-02", dict(vo02, first_err="BLOCK_ERR_PARSE"))
        self.assertEqual(comp_fe, [])
        _assert_problem(self, probs_fe, "first_err expected='BLOCK_ERR_TARGET_INVALID'")
        vo02_no_fe = dict(vo02)
        vo02_no_fe.pop("first_err")
        probs_nfe, _s, _d, comp_nfe, _r = _run_single_go_vector(fixtures["CV-VALIDATION-ORDER"], "CV-VO-02", vo02_no_fe)
        self.assertEqual(comp_nfe, [])
        _assert_problem(self, probs_nfe, "missing required first_err")
        htlc_ok = {"ok": False, "err": "TX_ERR_SIG_ALG_INVALID", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(fixtures["CV-HTLC-ORDERING"], "CV-H-Ordering", htlc_ok)[0], [])
        for bad_vc in (True, False, None):
            _assert_problem(self, _run_single_go_vector(fixtures["CV-HTLC-ORDERING"], "CV-H-Ordering", dict(htlc_ok, verify_called=bad_vc))[0], "verify_called must be absent")
        rp02 = {"ok": False, "err": "TX_ERR_NONCE_REPLAY", "duplicates": [10], "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(fixtures["CV-REPLAY"], "CV-RP-02", rp02)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-REPLAY"], "CV-RP-02", dict(rp02, duplicates=[10, 10]))[0], "duplicates expected=[10]")

    def test_compact_state_machine_sendcmpct_and_storm_projections(self):
        lf = _repo_fixtures_by_gate()["CV-COMPACT"]
        c09 = _zero_envelope({"state": "C", "pinned": True, "ttl": 3, "ttl_reset_count": 1})
        self.assertEqual(_run_single_go_vector(lf, "CV-C-09", c09)[0], [])
        c09_lit = _zero_envelope({"final_state": "C", "pinned": True, "ttl": 3, "ttl_reset_count": 1})
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-09", c09_lit)[0], "missing required state")
        c10 = _zero_envelope({"state": "EVICTED", "evicted": True, "ttl_reset_count": 1})
        self.assertEqual(_run_single_go_vector(lf, "CV-C-10", c10)[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-10", dict(c10, ttl=0))[0], "ttl must be absent")
        c11 = _zero_envelope({"state": "C", "pinned": True, "ttl": 3, "ttl_reset_count": 1, "checkblock_results": [False, False, True]})
        self.assertEqual(_run_single_go_vector(lf, "CV-C-11", c11)[0], [])
        c11_no_reset = dict(c11)
        c11_no_reset.pop("ttl_reset_count")
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-11", c11_no_reset)[0], "missing required ttl_reset_count")
        c15 = _zero_envelope({"invalid_indices": [0, 2, 0]})
        self.assertEqual(_run_single_go_vector(lf, "CV-C-15", c15)[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-15", dict(c15, mode=2))[0], "mode must be absent")
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-15", _zero_envelope({"invalid_indices": [0, 0, 2]}))[0], "invalid_indices expected=[0, 2, 0]")
        c15_alias = {"id": "CV-C-15-ALIAS", "op": "compact_sendcmpct_modes", "expect_ok": True, "expect_invalid_indices": [0, 2, 0]}
        exp_a, probs_a = runner.resolve_go_expectation("CV-COMPACT", c15_alias, lf.filename, lf.sha256)
        self.assertEqual(probs_a, [])
        self.assertEqual(runner.validate_go_response("CV-COMPACT", "CV-C-15-ALIAS", c15, exp_a), [])
        exp_c, probs_c = runner.resolve_go_expectation("CV-COMPACT", dict(c15_alias, expect_mode=1), lf.filename, lf.sha256)
        self.assertIsNone(exp_c)
        _assert_problem(self, probs_c, "conflicting expect_modes and expect_mode")
        self.assertEqual(_run_single_go_vector(lf, "CV-C-20", _zero_envelope({"storm_mode": True, "score": 1}))[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-20", _zero_envelope({"grace_active": True, "score": 1}))[0], "missing required storm_mode")
        self.assertEqual(_run_single_go_vector(lf, "CV-C-21", _zero_envelope({"disconnect": True}))[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-C-21", _zero_envelope({"storm_mode": True, "disconnect": True}))[0], "storm_mode must be absent")
        self.assertEqual(_run_single_go_vector(lf, "CV-C-24", _zero_envelope({"fill_pct": 93.75, "storm_mode": True, "admit": True}))[0], [])
        self.assertEqual(_run_single_go_vector(lf, "CV-C-27", _zero_envelope({"state": "B", "retained_chunks": [0, 2, 4], "missing_indices": [1, 3], "prefetch_targets": [1, 3]}))[0], [])

    def test_float_fields_reject_wrong_value_types_and_non_finite(self):
        lf = _repo_fixtures_by_gate()["CV-COMPACT"]
        bad_fill = ((50.0, "fill_pct expected=93.75 got=50.0"), (True, "fill_pct expected finite number"), (None, "fill_pct expected finite number"), ("93.75", "fill_pct expected finite number"), (float("nan"), "fill_pct expected finite number"), (float("inf"), "fill_pct expected finite number"))
        for bad_val, needle in bad_fill:
            with self.subTest(fill_pct=bad_val):
                probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-C-24", _zero_envelope({"fill_pct": bad_val, "storm_mode": True, "admit": True}))
                self.assertEqual(comp, [])
                _assert_problem(self, probs, needle)
        self.assertEqual(_run_single_go_vector(lf, "CV-C-18", _zero_envelope({"rate": 0.97}))[0], [])
        probs_r, _s, _d, comp_r, _r = _run_single_go_vector(lf, "CV-C-18", _zero_envelope({"rate": 0.5}))
        self.assertEqual(comp_r, [])
        _assert_problem(self, probs_r, "rate expected=0.97 got=0.5")

    def test_float_oversized_int_overflow_rejected_in_response_and_preflight(self):
        lf = _repo_fixtures_by_gate()["CV-COMPACT"]
        huge_int = 10**309
        bad_resp = _zero_envelope({"fill_pct": huge_int, "storm_mode": True, "admit": True})
        probs, _s, _d, comp, _r = _run_single_go_vector(lf, "CV-C-24", bad_resp)
        self.assertEqual(comp, [])
        _assert_problem(self, probs, "CV-COMPACT/CV-C-24: fill_pct expected finite number")
        single_c24 = runner.LoadedFixture(lf.filename, lf.sha256, {"gate": "CV-COMPACT", "vectors": [_find_vector(lf, "CV-C-24")]})
        with mock.patch.object(runner, "load_go_fixtures", return_value=[single_c24]), mock.patch.object(runner, "build_go_tool", return_value=pathlib.Path("go-cli")), mock.patch.object(runner, "call_tool", return_value=bad_resp), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            rc_exec = runner.main(["--go-only", "--only-gates", "CV-COMPACT"])
        self.assertEqual(rc_exec, 1)
        out_exec = stdout.getvalue()
        self.assertIn("CV-COMPACT/CV-C-24: fill_pct expected finite number", out_exec)
        self.assertIn("CV-COMPACT/CV-C-24: missing from completed identities", out_exec)
        vec = {"id": "FLT-OVF", "op": "compact_orphan_storm", "expect_ok": True, "expect_fill_pct": huge_int, "expect_storm_mode": True, "expect_admit": True}
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "CV-FLT-OVF.json").write_text(json.dumps({"gate": "CV-FLT-OVF", "vectors": [vec]}), encoding="utf-8")
            with mock.patch.object(runner, "FIXTURES_DIR", pathlib.Path(tmp)), mock.patch.object(runner, "build_go_tool") as build_fn, mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                rc = runner.main(["--go-only"])
        self.assertEqual(rc, 1)
        self.assertIn("CV-FLT-OVF/FLT-OVF: fill_pct expected finite number", stdout.getvalue())
        build_fn.assert_not_called()

    def test_float_accepts_finite_int_and_float_values(self):
        for val in (93.75, 0, 1):
            with self.subTest(finite_val=val):
                vec = {"id": f"FLT-{val}", "op": "compact_orphan_storm", "expect_ok": True, "expect_fill_pct": val, "expect_storm_mode": True, "expect_admit": True}
                exp, exp_probs = runner.resolve_go_expectation("CV-FLT", vec, "CV-FLT.json", "00" * 32)
                self.assertEqual(exp_probs, [])
                self.assertIsNotNone(exp)
                req_exp = runner.GoExpectation(True, None, (runner.GoFieldSpec("fill_pct", "float", float(val), "required"),))
                self.assertEqual(runner.validate_go_response("CV-FLT", vec["id"], {"ok": True, "fill_pct": val}, req_exp), [])

    def test_typed_list_element_types_containers_and_sorted_order(self):
        fixtures = _repo_fixtures_by_gate()
        lf_c, lf_r = fixtures["CV-COMPACT"], fixtures["CV-REPLAY"]
        c11_base = _zero_envelope({"state": "C", "pinned": True, "ttl": 3, "ttl_reset_count": 1})
        rp_base = {"ok": False, "err": "TX_ERR_NONCE_REPLAY", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        bad_cases = (
            ("c15_bool", lf_c, "CV-C-15", _zero_envelope({"invalid_indices": [False, 2, False]}), "invalid_indices expected int list"),
            ("c11_int", lf_c, "CV-C-11", dict(c11_base, checkblock_results=[0, 0, 1]), "checkblock_results expected bool list"),
            ("rp02_none", lf_r, "CV-RP-02", dict(rp_base, duplicates=None), "duplicates expected int list"),
            ("rp02_int", lf_r, "CV-RP-02", dict(rp_base, duplicates=21), "duplicates expected int list"),
        )
        for label, lf, vid, payload, needle in bad_cases:
            with self.subTest(case=label):
                probs, _s, _d, comp, _r = _run_single_go_vector(lf, vid, payload)
                self.assertEqual(comp, [])
                _assert_problem(self, probs, needle)
        probs_ok, _s, _d, comp_ok, _r = _run_single_go_vector(lf_r, "CV-RP-03", dict(rp_base, duplicates=[22, 21]))
        self.assertEqual(probs_ok, [])
        self.assertEqual(comp_ok, [("CV-REPLAY", "CV-RP-03")])

    def test_rotation_native_create_suites_requires_strict_ordered_base64(self):
        lf = _repo_fixtures_by_gate()["CV-NATIVE-ROTATION-CREATE"]
        expected_b64 = (("NATIVE-ROT-CREATE-SET-01", "AQ=="), ("NATIVE-ROT-CREATE-SET-02", "AQI="), ("NATIVE-ROT-CREATE-SET-03", "AQI="), ("NATIVE-ROT-CREATE-SET-04", "Ag=="), ("NATIVE-ROT-CREATE-SET-05", "Ag=="), ("NATIVE-ROT-CREATE-SET-06", "Ag=="))
        for vid, token in expected_b64:
            with self.subTest(vid=vid):
                self.assertEqual(_run_single_go_vector(lf, vid, _zero_envelope({"suite_ids": token}))[0], [])
        bad_cases = [("json_list", [1, 2], "expected base64 string"), ("reversed", "AgE=", "expected=[1, 2] got=[2, 1]"), ("bad_pad", "AQI", "invalid base64"), ("non_canonical_pad_bits", "AQJ=", "non-canonical base64"), ("extra_byte", "AQIA", "expected=[1, 2] got=[1, 2, 0]"), ("null_val", None, "expected base64 string")]
        for label, bad_val, needle in bad_cases:
            with self.subTest(case=label):
                probs = _run_single_go_vector(lf, "NATIVE-ROT-CREATE-SET-02", _zero_envelope({"suite_ids": bad_val}))[0]
                _assert_problem(self, probs, needle)

    def test_featurebits_and_flagday_keep_activity_independent_of_signaling(self):
        fixtures = _repo_fixtures_by_gate()
        fd06 = _zero_envelope({"state": "DEFINED", "boundary_height": 2016, "prev_window_signal_count": 0, "signal_window": 2016, "signal_threshold": 1815, "activation_height": 2000, "consensus_active": True})
        self.assertEqual(_run_single_go_vector(fixtures["CV-FLAGDAY"], "CV-FD-06-consensus-active-even-if-defined", fd06)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-FLAGDAY"], "CV-FD-06-consensus-active-even-if-defined", dict(fd06, consensus_active=False))[0], "consensus_active expected=True got=False")
        fd04 = _zero_envelope({"state": "LOCKED_IN", "boundary_height": 2016, "prev_window_signal_count": 1815, "signal_window": 2016, "signal_threshold": 1815, "estimated_activation_height": 4032, "activation_height": 2000, "consensus_active": True})
        self.assertEqual(_run_single_go_vector(fixtures["CV-FLAGDAY"], "CV-FD-04-signaling-ignored-high", fd04)[0], [])

    def test_featurebits_defined_and_locked_in_reject_spurious_fields(self):
        lf = _repo_fixtures_by_gate()["CV-FEATUREBITS"]
        fb01_id = "CV-FB-01-defined-before-start"
        fb01 = _zero_envelope({"state": "DEFINED", "boundary_height": 0, "prev_window_signal_count": 0, "signal_window": 2016, "signal_threshold": 1815})
        self.assertEqual(_run_single_go_vector(lf, fb01_id, fb01)[0], [])
        for key, val in (("activation_height", 2000), ("consensus_active", True), ("estimated_activation_height", 4032)):
            with self.subTest(vid=fb01_id, extra=key):
                _assert_problem(self, _run_single_go_vector(lf, fb01_id, {**fb01, key: val})[0], f"{key} must be absent")
        fb07_id = "CV-FB-07-lock-in-wins-over-timeout"
        fb07 = _zero_envelope({"state": "LOCKED_IN", "boundary_height": 2016, "prev_window_signal_count": 1815, "signal_window": 2016, "signal_threshold": 1815, "estimated_activation_height": 4032})
        self.assertEqual(_run_single_go_vector(lf, fb07_id, fb07)[0], [])
        for key, val in (("activation_height", 4032), ("consensus_active", False)):
            with self.subTest(vid=fb07_id, extra=key):
                _assert_problem(self, _run_single_go_vector(lf, fb07_id, {**fb07, key: val})[0], f"{key} must be absent")
        fb07_no_est = dict(fb07)
        fb07_no_est.pop("estimated_activation_height")
        _assert_problem(self, _run_single_go_vector(lf, fb07_id, fb07_no_est)[0], "missing required estimated_activation_height")

    def test_flagday_requires_zero_and_false_pointer_fields(self):
        lf = _repo_fixtures_by_gate()["CV-FLAGDAY"]
        fd01 = _zero_envelope({"state": "STARTED", "boundary_height": 0, "prev_window_signal_count": 0, "signal_window": 2016, "signal_threshold": 1815, "activation_height": 2000, "consensus_active": False})
        probs01, _s, _d, comp01, _r = _run_single_go_vector(lf, "CV-FD-01-pre-activation", fd01)
        self.assertEqual(probs01, [])
        self.assertEqual(comp01, [("CV-FLAGDAY", "CV-FD-01-pre-activation")])
        for key in ("boundary_height", "prev_window_signal_count", "consensus_active"):
            with self.subTest(missing=key):
                miss = dict(fd01)
                miss.pop(key)
                probs_m, _s, _d, comp_m, _r = _run_single_go_vector(lf, "CV-FD-01-pre-activation", miss)
                self.assertEqual(comp_m, [])
                _assert_problem(self, probs_m, f"missing required {key}")

    def test_simplicity_refusals_require_trace_counters_when_declared(self):
        lf = _repo_fixtures_by_gate()["CV-SIMPLICITY-EXEC"]
        se02 = {"ok": False, "err": "TX_ERR_SIMPLICITY_BUDGET_EXCEEDED", "accepted": True, "final_counter": 400000, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf, "CV-SE-EXEC-002", se02)[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-SE-EXEC-002", dict(se02, final_counter=399999))[0], "final_counter expected=400000 got=399999")
        pe07 = {"ok": False, "err": "TX_ERR_SIMPLICITY_DECODE", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf, "CV-SE-PE-007", pe07)[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-SE-PE-007", dict(pe07, accepted=False))[0], "accepted must be absent")
        mem02 = {"ok": False, "err": "TX_ERR_SIMPLICITY_BUDGET_EXCEEDED", "accepted": False, "final_counter": 0, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf, "CV-SE-MEM-002", mem02)[0], [])
        for key in ("accepted", "final_counter"):
            with self.subTest(missing=key):
                bad_m = dict(mem02)
                bad_m.pop(key)
                _assert_problem(self, _run_single_go_vector(lf, "CV-SE-MEM-002", bad_m)[0], f"missing required {key}")
        pe01 = _zero_envelope({"accepted": True, "final_counter": 1})
        self.assertEqual(_run_single_go_vector(lf, "CV-SE-PE-001", pe01)[0], [])
        _assert_problem(self, _run_single_go_vector(lf, "CV-SE-PE-001", dict(pe01, accepted=False))[0], "accepted expected=True got=False")
        _assert_problem(self, _run_single_go_vector(lf, "CV-SE-PE-001", dict(pe01, final_counter=2))[0], "final_counter expected=1 got=2")
        no_acc = dict(pe01)
        no_acc.pop("accepted")
        _assert_problem(self, _run_single_go_vector(lf, "CV-SE-PE-001", no_acc)[0], "missing required accepted")

    def test_tx_weight_positive_vectors_require_zero_counters_and_exact_values(self):
        lf_w = _repo_fixtures_by_gate()["CV-WEIGHT"]
        w01 = {"ok": True, "weight": 242, "da_bytes": 0, "anchor_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf_w, "WEIGHT-01", w01)[0], [])
        for key in ("weight", "da_bytes", "anchor_bytes"):
            with self.subTest(missing=key):
                bad_w = dict(w01)
                bad_w.pop(key)
                _assert_problem(self, _run_single_go_vector(lf_w, "WEIGHT-01", bad_w)[0], f"missing required {key}")
        _assert_problem(self, _run_single_go_vector(lf_w, "WEIGHT-01", dict(w01, weight=241))[0], "weight expected=242 got=241")
        w04 = {"ok": True, "weight": 1107, "da_bytes": 1, "anchor_bytes": 32}
        self.assertEqual(_run_single_go_vector(lf_w, "WEIGHT-04", w04)[0], [])
        _assert_problem(self, _run_single_go_vector(lf_w, "WEIGHT-04", dict(w04, da_bytes=0))[0], "da_bytes expected=1 got=0")
        _assert_problem(self, _run_single_go_vector(lf_w, "WEIGHT-04", dict(w04, anchor_bytes=31))[0], "anchor_bytes expected=32 got=31")

    def test_stale_negative_rows_and_weight_02_zero_counters(self):
        fixtures = _repo_fixtures_by_gate()
        lf_w = fixtures["CV-WEIGHT"]
        w02 = {"ok": False, "err": "TX_ERR_SIG_NONCANONICAL", "weight": 0, "da_bytes": 0, "anchor_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf_w, "WEIGHT-02", w02)[0], [])
        for missing_key in ("weight", "da_bytes", "anchor_bytes"):
            with self.subTest(missing=missing_key):
                bad_w = dict(w02)
                bad_w.pop(missing_key)
                _assert_problem(self, _run_single_go_vector(lf_w, "WEIGHT-02", bad_w)[0], f"missing required {missing_key}")
        _assert_problem(self, _run_single_go_vector(lf_w, "WEIGHT-02", dict(w02, weight=7476))[0], "weight expected=0 got=7476")
        mutated_w02 = dict(_find_vector(lf_w, "WEIGHT-02"), expect_weight=7477)
        exp_mut, probs_mut = runner.resolve_go_expectation("CV-WEIGHT", mutated_w02, lf_w.filename, lf_w.sha256)
        self.assertIsNone(exp_mut)
        _assert_problem(self, probs_mut, "stale metadata pin mismatch for expect_weight")
        refusal = {"ok": False, "err": "TX_ERR_SIG_NONCANONICAL", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(fixtures["CV-SIG"], "CV-SIG-01", refusal)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-SIG"], "CV-SIG-01", dict(refusal, consumed=7247))[0], "consumed must be absent")
        sig02a = dict(refusal, err="TX_ERR_SIG_ALG_INVALID")
        self.assertEqual(_run_single_go_vector(fixtures["CV-SIG"], "CV-SIG-02a", sig02a)[0], [])
        self.assertEqual(_run_single_go_vector(fixtures["CV-SUBSIDY"], "CV-SUB-04", refusal)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-SUBSIDY"], "CV-SUB-04", dict(refusal, block_hash="aa" * 32))[0], "block_hash must be absent")
        self.assertEqual(_run_single_go_vector(fixtures["CV-UTXO-BASIC"], "CV-U-COINBASE-IMMATURE-02", refusal)[0], [])
        _assert_problem(self, _run_single_go_vector(fixtures["CV-UTXO-BASIC"], "CV-U-COINBASE-IMMATURE-02", dict(refusal, fee="100"))[0], "fee must be absent")

    def test_merkle_inequality_and_rotation_descriptor_diagnostics(self):
        fixtures = _repo_fixtures_by_gate()
        lf_m = fixtures["CV-MERKLE"]
        odd_vec = _find_vector(lf_m, "CV-MERKLE-ODD-DUP")
        exp_odd, probs_res = runner.resolve_go_expectation("CV-MERKLE", odd_vec, lf_m.filename, lf_m.sha256)
        self.assertEqual(probs_res, [])
        self.assertIsNotNone(exp_odd)
        self.assertEqual(exp_odd.fields[0].not_equal, odd_vec["expect_not_merkle_root"])
        odd = _zero_envelope({"merkle_root": odd_vec["expect_merkle_root"]})
        self.assertEqual(runner.validate_go_response("CV-MERKLE", "CV-MERKLE-ODD-DUP", odd, exp_odd), [])
        self.assertEqual(_run_single_go_vector(lf_m, "CV-MERKLE-ODD-DUP", odd)[0], [])
        eq_vec = dict(odd_vec, expect_not_merkle_root=odd_vec["expect_merkle_root"])
        exp_eq, probs_eq = runner.resolve_go_expectation("CV-MERKLE", eq_vec, lf_m.filename, lf_m.sha256)
        self.assertEqual(probs_eq, [])
        self.assertIsNotNone(exp_eq)
        _assert_problem(self, runner.validate_go_response("CV-MERKLE", "CV-MERKLE-ODD-DUP", odd, exp_eq), "violated inequality")
        exp_bad, probs_bad = runner.resolve_go_expectation("CV-MERKLE", dict(odd_vec, expect_not_merkle_root=123), lf_m.filename, lf_m.sha256)
        self.assertIsNone(exp_bad)
        _assert_problem(self, probs_bad, "expect_not_merkle_root expected str")
        lf_rot = fixtures["CV-NATIVE-ROTATION-DESCRIPTOR"]
        rot_refusal = {"ok": False, "err": "descriptor-not-activated", "diagnostics": {"rotation_validation_err": "rotation-invalid"}, "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf_rot, "NATIVE-ROT-DESC-01", rot_refusal)[0], [])
        _assert_problem(self, _run_single_go_vector(lf_rot, "NATIVE-ROT-DESC-01", dict(rot_refusal, diagnostics="bad"))[0], "diagnostics expected object")
        self.assertEqual(_run_single_go_vector(lf_rot, "NATIVE-ROT-DESC-08", _zero_envelope({}))[0], [])
        probs_pos_diag, _s, _d, comp_pos_diag, _r = _run_single_go_vector(lf_rot, "NATIVE-ROT-DESC-08", _zero_envelope({"diagnostics": {"rotation_validation_err": "spurious"}}))
        _assert_problem(self, probs_pos_diag, "unexpected key diagnostics")
        self.assertEqual(comp_pos_diag, [])
        merkle_refusal = {"ok": False, "err": "TX_ERR_PARSE", "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf_m, "NEG-MERKLE-EMPTY-TXIDS", merkle_refusal)[0], [])
        probs_neg_diag, _s, _d, comp_neg_diag, _r = _run_single_go_vector(lf_m, "NEG-MERKLE-EMPTY-TXIDS", dict(merkle_refusal, diagnostics={"x": 1}))
        _assert_problem(self, probs_neg_diag, "unexpected key diagnostics")
        self.assertEqual(comp_neg_diag, [])

    def test_ordered_and_sorted_list_semantics_across_operations(self):
        fixtures = _repo_fixtures_by_gate()
        lf_dt, lf_c = fixtures["CV-DETERMINISM"], fixtures["CV-COMPACT"]
        self.assertEqual(_run_single_go_vector(lf_dt, "CV-DT-01", _zero_envelope({"sorted_keys": ["k1", "k2", "k3"]}))[0], [])
        _assert_problem(self, _run_single_go_vector(lf_dt, "CV-DT-01", _zero_envelope({"sorted_keys": ["k3", "k1", "k2"]}))[0], "sorted_keys expected=")
        self.assertEqual(_run_single_go_vector(lf_c, "CV-C-26", _zero_envelope({"evict_order": ["da-01", "da-02", "da-03"]}))[0], [])
        _assert_problem(self, _run_single_go_vector(lf_c, "CV-C-26", _zero_envelope({"evict_order": ["da-03", "da-01", "da-02"]}))[0], "evict_order expected=")
        c11_bad = _zero_envelope({"state": "C", "pinned": True, "ttl": 3, "ttl_reset_count": 1, "checkblock_results": [True, False, False]})
        _assert_problem(self, _run_single_go_vector(lf_c, "CV-C-11", c11_bad)[0], "checkblock_results expected=")
        c23 = {"ok": False, "err": "missing telemetry fields", "missing_fields": ["recovery_success_rate", "peer_quality_score"], "weight": 0, "anchor_bytes": 0, "da_bytes": 0}
        self.assertEqual(_run_single_go_vector(lf_c, "CV-C-23", c23)[0], [])
        _assert_problem(self, _run_single_go_vector(lf_c, "CV-C-23", dict(c23, missing_fields=["peer_quality_score", "peer_quality_score", "recovery_success_rate"]))[0], "missing_fields expected=")
        c28 = _zero_envelope({"retained_peer": "peer-a", "duplicates_dropped": 2, "penalized_peers": ["peer-c", "peer-b"]})
        self.assertEqual(_run_single_go_vector(lf_c, "CV-C-28", c28)[0], [])
        _assert_problem(self, _run_single_go_vector(lf_c, "CV-C-28", dict(c28, penalized_peers=["peer-b", "peer-b", "peer-c"]))[0], "penalized_peers expected=")
        c07_exp, c07_probs = runner.resolve_go_expectation("CV-COMPACT", dict(_find_vector(lf_c, "CV-C-07"), expect_invalid_indices=[3, 17]), lf_c.filename, lf_c.sha256)
        self.assertEqual(c07_probs, [])
        self.assertEqual(runner.validate_go_response("CV-COMPACT", "CV-C-07", _zero_envelope({"fallback": True, "invalid_indices": [17, 3]}), c07_exp), [])
        _assert_problem(self, runner.validate_go_response("CV-COMPACT", "CV-C-07", _zero_envelope({"fallback": True, "invalid_indices": [3, 3, 17]}), c07_exp), "invalid_indices expected=")


if __name__ == "__main__":
    unittest.main()
