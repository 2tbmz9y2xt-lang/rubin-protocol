#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import os
# Tests execute repo-local Python CLIs through argv lists only.
import subprocess  # nosec B404
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPARE = REPO_ROOT / "scripts" / "runtime_perf" / "compare_runtime_perf.py"
PARSE_COMBINED = REPO_ROOT / "scripts" / "benchmarks" / "parse_go_bench.py"
RUN_COMBINED = REPO_ROOT / "scripts" / "benchmarks" / "run_combined_load_benchmark.sh"
SLO = REPO_ROOT / "scripts" / "benchmarks" / "combined_load_slo.json"
TREND = REPO_ROOT / "scripts" / "runtime_perf" / "build_runtime_perf_trend.py"


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _nested_go_doc(depth: int) -> str:
    return '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0},"BenchmarkMempoolRelayMetadata":{"ns_per_op":100.0},"BenchmarkCloneChainState":{"ns_per_op":100.0}},"pad":' + '{"a":' * (depth - 1) + "1" + "}" * (depth - 1) + "}"


def _reject_const(tok: str) -> None:
    raise AssertionError(tok)


class RuntimePerfAdvisoryTests(unittest.TestCase):
    def _run_cli(self, script: Path, args: list[str], *, go_only: str | None = None, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "RUBIN_GO_ONLY": go_only} if go_only is not None else {k: v for k, v in os.environ.items() if k != "RUBIN_GO_ONLY"}
        if extra_env:
            env.update(extra_env)
        # The command is a repo-local script through sys.executable with temp file arguments only.
        return subprocess.run([sys.executable, str(script), *args], check=False, capture_output=True, text=True, env=env)  # nosec B603

    def _assert_default_json_loads(self, path: Path) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONINTMAXSTRDIGITS"}
        # The command invokes sys.executable to parse a temp output artifact without PYTHONINTMAXSTRDIGITS.
        proc = subprocess.run([sys.executable, "-c", "import json, pathlib, sys; json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))", str(path)], check=False, capture_output=True, text=True, env=env)  # nosec B603
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def run_compare(self, base: Path, head: Path, out: Path, *, go_only: str | None = None, extra_env: dict[str, str] | None = None) -> dict:
        summary = out / "summary.md"
        delta = out / "delta.json"
        proc = self._run_cli(COMPARE, ["--base-dir", str(base), "--head-dir", str(head), "--summary", str(summary), "--output", str(delta)], go_only=go_only, extra_env=extra_env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(summary.exists())
        self.assertTrue(delta.exists())
        raw_delta = delta.read_text(encoding="utf-8")

        def reject_non_standard_json_constant(token: str):
            raise AssertionError(f"delta.json contains non-standard JSON constant {token}")

        return json.loads(raw_delta, parse_constant=reject_non_standard_json_constant)

    def test_all_selected_low_noise_metrics_pass_when_within_thresholds(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {"iterations": 1, "ns_per_op": 100.0, "b_per_op": 10.0, "allocs_per_op": 1.0},
                        "BenchmarkMempoolRelayMetadata": {"iterations": 1, "ns_per_op": 100.0, "b_per_op": 10.0, "allocs_per_op": 1.0},
                        "BenchmarkCloneChainState": {"iterations": 1, "ns_per_op": 100.0, "b_per_op": 10.0, "allocs_per_op": 1.0},
                    },
                },
            )
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {"iterations": 1, "ns_per_op": 110.0, "b_per_op": 10.0, "allocs_per_op": 1.0},
                        "BenchmarkMempoolRelayMetadata": {"iterations": 1, "ns_per_op": 110.0, "b_per_op": 10.0, "allocs_per_op": 1.0},
                        "BenchmarkCloneChainState": {"iterations": 1, "ns_per_op": 110.0, "b_per_op": 10.0, "allocs_per_op": 1.0},
                    },
                },
            )
            write_json(
                base / "rust_metrics.json",
                {
                    "suite": "rust",
                    "metrics": {
                        "rubin_node_txpool/admit": {"ns_per_op": 100.0},
                        "rubin_node_txpool/relay_metadata": {"ns_per_op": 100.0},
                        "rubin_node_chainstate_clone": {"ns_per_op": 100.0},
                    },
                },
            )
            write_json(
                head / "rust_metrics.json",
                {
                    "suite": "rust",
                    "metrics": {
                        "rubin_node_txpool/admit": {"ns_per_op": 110.0},
                        "rubin_node_txpool/relay_metadata": {"ns_per_op": 110.0},
                        "rubin_node_chainstate_clone": {"ns_per_op": 110.0},
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")
            summary_text = (root / "out" / "summary.md").read_text(encoding="utf-8")

        self.assertEqual(doc["input_issues"], [])
        self.assertEqual(doc["advisory_status"], "pass")
        self.assertTrue(all(item["status"] == "pass" for item in doc["advisory"]))
        self.assertIn("Overall advisory status: `pass`", summary_text)

    def test_selected_low_noise_regression_warns_without_failing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                        "BenchmarkMempoolRelayMetadata": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                        "BenchmarkCloneChainState": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                        "BenchmarkMinerBuildContext": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                    },
                },
            )
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 130.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                        "BenchmarkMempoolRelayMetadata": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                        "BenchmarkCloneChainState": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                        "BenchmarkMinerBuildContext": {
                            "iterations": 1,
                            "ns_per_op": 1000.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                    },
                },
            )
            write_json(
                base / "rust_metrics.json",
                {
                    "suite": "rust",
                    "metrics": {
                        "rubin_node_txpool/admit": {"ns_per_op": 100.0},
                        "rubin_node_txpool/relay_metadata": {"ns_per_op": 100.0},
                        "rubin_node_chainstate_clone": {"ns_per_op": 100.0},
                    },
                },
            )
            write_json(
                head / "rust_metrics.json",
                {
                    "suite": "rust",
                    "metrics": {
                        "rubin_node_txpool/admit": {"ns_per_op": 100.0},
                        "rubin_node_txpool/relay_metadata": {"ns_per_op": 100.0},
                        "rubin_node_chainstate_clone": {"ns_per_op": 100.0},
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")
            summary_text = (root / "out" / "summary.md").read_text(encoding="utf-8")

        self.assertEqual(doc["input_issues"], [])
        self.assertEqual(doc["advisory_status"], "warn")
        self.assertIn("Overall advisory status: `warn`", summary_text)
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "warn")
        self.assertEqual(add_tx["baseline"], 100.0)
        self.assertEqual(add_tx["observed"], 130.0)
        self.assertEqual(add_tx["threshold_pct"], 20.0)
        miner = next(row for row in doc["go"] if row["name"] == "BenchmarkMinerBuildContext")
        self.assertEqual(miner["advisory"]["ns_per_op"]["status"], "unselected")

    def test_missing_or_malformed_metrics_are_no_data_not_regression(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            base.mkdir()
            head.mkdir()
            (base / "go_metrics.json").write_text("{not-json\n", encoding="utf-8")
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 130.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")

        self.assertIn("malformed JSON", "\n".join(doc["input_issues"]))
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "no_data")
        self.assertIn("malformed JSON", add_tx["reason"])
        self.assertNotEqual(add_tx["status"], "warn")
        go_row = next(row for row in doc["go"] if row["name"] == "BenchmarkMempoolAddTx")
        self.assertIn("malformed JSON", go_row["advisory"]["ns_per_op"]["reason"])
        self.assertEqual(doc["rust"], [])

    def test_non_object_metric_entry_is_no_data_not_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": [],
                    },
                },
            )
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 130.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")

        self.assertIn("metrics entry for BenchmarkMempoolAddTx is list", "\n".join(doc["input_issues"]))
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "no_data")
        self.assertIn("expected object", add_tx["reason"])

    def test_malformed_unselected_entry_does_not_mask_selected_warning(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            for side, add_tx_ns in [(base, 100.0), (head, 130.0)]:
                write_json(
                    side / "go_metrics.json",
                    {
                        "suite": "go",
                        "metrics": {
                            "BenchmarkMempoolAddTx": {
                                "iterations": 1,
                                "ns_per_op": add_tx_ns,
                                "b_per_op": 10.0,
                                "allocs_per_op": 1.0,
                            },
                            "BenchmarkMinerBuildContext": [],
                        },
                    },
                )

            doc = self.run_compare(base, head, root / "out")

        self.assertIn("metrics entry for BenchmarkMinerBuildContext is list", "\n".join(doc["input_issues"]))
        self.assertEqual(doc["advisory_status"], "warn")
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "warn")
        self.assertEqual(add_tx["baseline"], 100.0)
        self.assertEqual(add_tx["observed"], 130.0)
        miner = next(row for row in doc["go"] if row["name"] == "BenchmarkMinerBuildContext")
        self.assertEqual(miner["advisory"]["ns_per_op"]["status"], "unselected")

    def test_malformed_missing_list_does_not_mask_selected_warning(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            for side, add_tx_ns in [(base, 100.0), (head, 130.0)]:
                write_json(
                    side / "go_metrics.json",
                    {
                        "suite": "go",
                        "metrics": {
                            "BenchmarkMempoolAddTx": {
                                "iterations": 1,
                                "ns_per_op": add_tx_ns,
                                "b_per_op": 10.0,
                                "allocs_per_op": 1.0,
                            },
                        },
                        "missing": "not-a-list",
                    },
                )

            doc = self.run_compare(base, head, root / "out")

        self.assertIn("field 'missing' is str, expected list", "\n".join(doc["input_issues"]))
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "warn")

    def test_missing_unselected_row_summary_matches_json_status(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMinerBuildContext": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        },
                    },
                },
            )
            write_json(head / "go_metrics.json", {"suite": "go", "metrics": {}})

            doc = self.run_compare(base, head, root / "out")
            summary_text = (root / "out" / "summary.md").read_text(encoding="utf-8")

        miner = next(row for row in doc["go"] if row["name"] == "BenchmarkMinerBuildContext")
        self.assertEqual(miner["advisory"]["ns_per_op"]["status"], "unselected")
        self.assertIn("| `BenchmarkMinerBuildContext` | 100 | missing | n/a | unselected |", summary_text)

    def test_malformed_exit_code_records_input_issue_without_masking_warning(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            for side, add_tx_ns in [(base, 100.0), (head, 130.0)]:
                write_json(
                    side / "go_metrics.json",
                    {
                        "suite": "go",
                        "metrics": {
                            "BenchmarkMempoolAddTx": {
                                "iterations": 1,
                                "ns_per_op": add_tx_ns,
                                "b_per_op": 10.0,
                                "allocs_per_op": 1.0,
                            },
                        },
                    },
                )
            (base / "exit_code.txt").write_text("not-an-int\n", encoding="utf-8")
            (head / "exit_code.txt").write_text("0\n", encoding="utf-8")

            doc = self.run_compare(base, head, root / "out")

        self.assertIsNone(doc["base_exit_code"])
        self.assertEqual(doc["head_exit_code"], 0)
        self.assertIn("malformed exit code", "\n".join(doc["input_issues"]))
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "warn")

    def test_invalid_utf8_metric_artifact_is_no_data_not_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            base.mkdir(parents=True)
            (base / "go_metrics.json").write_bytes(b"\xff\xfe")
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 130.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")

        self.assertIn("invalid UTF-8", "\n".join(doc["input_issues"]))
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "no_data")

    def test_invalid_utf8_exit_code_records_input_issue_without_masking_warning(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            for side, add_tx_ns in [(base, 100.0), (head, 130.0)]:
                write_json(
                    side / "go_metrics.json",
                    {
                        "suite": "go",
                        "metrics": {
                            "BenchmarkMempoolAddTx": {
                                "iterations": 1,
                                "ns_per_op": add_tx_ns,
                                "b_per_op": 10.0,
                                "allocs_per_op": 1.0,
                            },
                        },
                    },
                )
            (base / "exit_code.txt").write_bytes(b"\xff\xfe")

            doc = self.run_compare(base, head, root / "out")

        self.assertIsNone(doc["base_exit_code"])
        self.assertIn("invalid UTF-8", "\n".join(doc["input_issues"]))
        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "warn")

    def test_non_finite_selected_metric_is_no_data_not_pass(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": float("nan"),
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")

        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "no_data")
        self.assertIn("non-finite", add_tx["reason"])
        self.assertIsNone(add_tx["observed"])
        self.assertIsNone(add_tx["delta_pct"])
        row = next(item for item in doc["go"] if item["name"] == "BenchmarkMempoolAddTx")
        self.assertIsNone(row["head"])

    def test_negative_selected_metric_is_no_data_not_pass(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 100.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": -1.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")

        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "no_data")
        self.assertIn("negative metric value", add_tx["reason"])
        self.assertIsNone(add_tx["delta_pct"])

    def test_rust_missing_list_surfaces_rows_and_no_data(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            for side in [base, head]:
                write_json(
                    side / "rust_metrics.json",
                    {
                        "suite": "rust",
                        "metrics": {
                            "rubin_node_txpool/admit": {"ns_per_op": 100.0},
                        },
                        "missing": ["rubin_node_txpool/relay_metadata"],
                    },
                )

            doc = self.run_compare(base, head, root / "out")
            summary_text = (root / "out" / "summary.md").read_text(encoding="utf-8")

        self.assertEqual(doc["missing"]["rust"]["base"], ["rubin_node_txpool/relay_metadata"])
        self.assertEqual(doc["missing"]["rust"]["head"], ["rubin_node_txpool/relay_metadata"])
        missing_row = next(row for row in doc["rust"] if row["name"] == "rubin_node_txpool/relay_metadata")
        self.assertIsNone(missing_row["base"])
        self.assertIsNone(missing_row["head"])
        self.assertEqual(missing_row["advisory"]["ns_per_op"]["status"], "no_data")
        self.assertIn("rubin_node_txpool/relay_metadata", summary_text)

    def test_combined_load_slo_breach_is_advisory_warn_exit_zero(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = root / "bench.txt"
            out = root / "combined.json"
            summary = root / "summary.md"
            raw.write_text(
                "setup banner from wrapper\n"
                "BenchmarkValidateBlockBasicCombinedLoad-8 1 4000000000 ns/op "
                "12 custom/op 900000000 B/op 4000000 allocs/op 99 verifies/op\n",
                encoding="utf-8",
            )
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(raw),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                    "--summary",
                    str(summary),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(out.read_text(encoding="utf-8"))
            summary_text = summary.read_text(encoding="utf-8")

        self.assertEqual(doc["status"], "warn")
        self.assertTrue(doc["advisory"])
        self.assertIn("workflow remains non-blocking", doc["reason"])
        self.assertIn("Status: `warn`", summary_text)

    def test_missing_combined_load_input_file_writes_no_data_summary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "combined.json"
            summary = root / "summary.md"
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(root / "missing-benchmark.txt"),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                    "--summary",
                    str(summary),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(out.read_text(encoding="utf-8"))
            summary_text = summary.read_text(encoding="utf-8")

        self.assertEqual(doc["status"], "no_data")
        self.assertIn("benchmark output not found", doc["reason"])
        self.assertIn("Status: `no_data`", summary_text)

    def test_combined_load_wrapper_emits_no_data_when_benchmark_command_fails(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "combined"
            env = os.environ.copy()
            env["RUBIN_OPENSSL_PREFIX"] = str(root / "missing-openssl")
            # The command is a repo-local shell wrapper with temp artifact output only.
            proc = subprocess.run(  # nosec B603
                [str(RUN_COMBINED), str(out_dir)],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads((out_dir / "combined_load_metrics.json").read_text(encoding="utf-8"))
            summary_text = (out_dir / "combined_load_summary.md").read_text(encoding="utf-8")
            raw_exists = (out_dir / "combined_load_benchmark.txt").exists()

        self.assertEqual(doc["status"], "no_data")
        self.assertIn("benchmark command failed", doc["reason"])
        self.assertIn("Status: `no_data`", summary_text)
        self.assertTrue(raw_exists)
        self.assertIn("RUBIN_OPENSSL_PREFIX", proc.stderr)
        self.assertIn("benchmark command failed", proc.stderr)

    def test_combined_load_producer_failure_overrides_valid_stdout(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = root / "bench.txt"
            out = root / "combined.json"
            summary = root / "summary.md"
            raw.write_text(
                "BenchmarkValidateBlockBasicCombinedLoad-8 1 4000000000 ns/op "
                "900000000 B/op 4000000 allocs/op\n",
                encoding="utf-8",
            )
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(raw),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                    "--summary",
                    str(summary),
                    "--producer-exit-code",
                    "1",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(out.read_text(encoding="utf-8"))
            summary_text = summary.read_text(encoding="utf-8")

        self.assertEqual(doc["status"], "no_data")
        self.assertIn("benchmark command failed with status 1", doc["reason"])
        self.assertIn("Status: `no_data`", summary_text)

    def test_malformed_combined_load_metric_has_distinct_no_data_reason(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = root / "bench.txt"
            out = root / "combined.json"
            raw.write_text(
                "BenchmarkValidateBlockBasicCombinedLoad-8 1 4000000000 ns/op 4000000 allocs/op\n",
                encoding="utf-8",
            )
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(raw),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(out.read_text(encoding="utf-8"))

        self.assertEqual(doc["status"], "no_data")
        self.assertIn("missing required metric", doc["reason"])
        self.assertNotIn("not found", doc["reason"])

    def test_malformed_combined_load_numeric_token_is_no_data_not_traceback(self):
        for token in ["400..0", "NaN", "-400"]:
            with self.subTest(token=token), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                raw = root / "bench.txt"
                out = root / "combined.json"
                raw.write_text(
                    f"BenchmarkValidateBlockBasicCombinedLoad-8 1 {token} ns/op "
                    "900000000 B/op 4000000 allocs/op\n",
                    encoding="utf-8",
                )
                # The command is a repo-local script through sys.executable with temp file arguments only.
                proc = subprocess.run(  # nosec B603
                    [
                        sys.executable,
                        str(PARSE_COMBINED),
                        "--input",
                        str(raw),
                        "--slo",
                        str(SLO),
                        "--output",
                        str(out),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                doc = json.loads(out.read_text(encoding="utf-8"))

            self.assertEqual(doc["status"], "no_data")
            self.assertIn("malformed ns_per_op", doc["reason"])
            self.assertNotIn("Traceback", proc.stderr)

    def test_invalid_utf8_combined_load_input_writes_no_data_summary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = root / "bench.txt"
            out = root / "combined.json"
            summary = root / "summary.md"
            raw.write_bytes(b"\xff\xfe")
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(raw),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                    "--summary",
                    str(summary),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(out.read_text(encoding="utf-8"))
            summary_text = summary.read_text(encoding="utf-8")

        self.assertEqual(doc["status"], "no_data")
        self.assertIn("benchmark output unreadable", doc["reason"])
        self.assertIn("Status: `no_data`", summary_text)
        self.assertNotIn("Traceback", proc.stderr)

    def test_invalid_combined_load_slo_threshold_fails_closed(self):
        for limit_key in ["max_ns_per_op", "max_b_per_op", "max_allocs_per_op"]:
            for value in [float("nan"), float("inf"), -1.0, 0.0]:
                with self.subTest(limit_key=limit_key, value=str(value)), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    raw = root / "bench.txt"
                    slo = root / "slo.json"
                    out = root / "combined.json"
                    raw.write_text(
                        "BenchmarkValidateBlockBasicCombinedLoad-8 1 4000000000 ns/op "
                        "900000000 B/op 4000000 allocs/op\n",
                        encoding="utf-8",
                    )
                    payload = json.loads(SLO.read_text(encoding="utf-8"))
                    payload[limit_key] = value
                    write_json(slo, payload)
                    # The command is a repo-local script through sys.executable with temp file arguments only.
                    proc = subprocess.run(  # nosec B603
                        [
                            sys.executable,
                            str(PARSE_COMBINED),
                            "--input",
                            str(raw),
                            "--slo",
                            str(slo),
                            "--output",
                            str(out),
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                    )

                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(out.exists())
                self.assertIn(f"SLO {limit_key}", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

    def test_invalid_combined_load_slo_benchmark_fails_closed(self):
        for value in [
            None,
            "",
            "   ",
            " BenchmarkValidateBlockBasicCombinedLoad ",
            "BenchmarkValidate BlockBasicCombinedLoad",
            "BenchmarkValidate\tBlockBasicCombinedLoad",
            "BenchmarkValidateBlockBasicCombinedLoad-8",
            123,
        ]:
            with self.subTest(value=repr(value)), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                raw = root / "bench.txt"
                slo = root / "slo.json"
                out = root / "combined.json"
                raw.write_text(
                    "BenchmarkValidateBlockBasicCombinedLoad-8 1 4000000000 ns/op "
                    "900000000 B/op 4000000 allocs/op\n",
                    encoding="utf-8",
                )
                payload = json.loads(SLO.read_text(encoding="utf-8"))
                payload["benchmark"] = value
                write_json(slo, payload)
                # The command is a repo-local script through sys.executable with temp file arguments only.
                proc = subprocess.run(  # nosec B603
                    [
                        sys.executable,
                        str(PARSE_COMBINED),
                        "--input",
                        str(raw),
                        "--slo",
                        str(slo),
                        "--output",
                        str(out),
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )

            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(out.exists())
            self.assertIn("SLO benchmark must", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_non_numeric_selected_metric_is_no_data_not_traceback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "base"
            head = root / "head"
            write_json(
                base / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": "n/a",
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )
            write_json(
                head / "go_metrics.json",
                {
                    "suite": "go",
                    "metrics": {
                        "BenchmarkMempoolAddTx": {
                            "iterations": 1,
                            "ns_per_op": 130.0,
                            "b_per_op": 10.0,
                            "allocs_per_op": 1.0,
                        }
                    },
                },
            )

            doc = self.run_compare(base, head, root / "out")

        add_tx = next(item for item in doc["advisory"] if item["benchmark"] == "BenchmarkMempoolAddTx")
        self.assertEqual(add_tx["status"], "no_data")
        self.assertIn("non-numeric", add_tx["reason"])

    def test_missing_combined_load_line_is_no_data_not_regression(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = root / "bench.txt"
            out = root / "combined.json"
            raw.write_text("dev-env banner\nok no benchmark here\n", encoding="utf-8")
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(raw),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            doc = json.loads(out.read_text(encoding="utf-8"))

        self.assertEqual(doc["status"], "no_data")
        self.assertEqual(doc["violations"], [])
        self.assertIn("not found", doc["reason"])

    def test_unmatched_combined_load_slo_benchmark_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = root / "bench.txt"
            out = root / "combined.json"
            raw.write_text(
                "BenchmarkDifferentCombinedLoad-8 1 400 ns/op 10 B/op 1 allocs/op\n",
                encoding="utf-8",
            )
            # The command is a repo-local script through sys.executable with temp file arguments only.
            proc = subprocess.run(  # nosec B603
                [
                    sys.executable,
                    str(PARSE_COMBINED),
                    "--input",
                    str(raw),
                    "--slo",
                    str(SLO),
                    "--output",
                    str(out),
                ],
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertEqual(proc.returncode, 1)
        self.assertFalse(out.exists())
        self.assertIn("SLO benchmark", proc.stderr)
        self.assertIn("BenchmarkDifferentCombinedLoad", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_advisory_threshold_registry_matches_trend_low_noise_candidates(self):
        compare = load_module(COMPARE, "compare_runtime_perf_for_test")
        trend = load_module(TREND, "build_runtime_perf_trend_for_test")

        threshold_keys = {
            (item["suite"], item["benchmark"], item["metric"])
            for item in compare.ADVISORY_THRESHOLDS
        }
        trend_keys = {
            (item["suite"], item["benchmark"], item["metric"])
            for item in trend.LOW_NOISE_CANDIDATES
            if item["suite"] in {"go", "rust"}
        }

        self.assertEqual(threshold_keys, trend_keys)

    def test_go_only_compare_excludes_rust_and_checks_threshold_boundaries(self):
        def go_doc(add_ns: float, relay_ns: float, clone_ns: float, miner_ns: float = 100.0) -> dict:
            pairs = (("BenchmarkMempoolAddTx", add_ns), ("BenchmarkMempoolRelayMetadata", relay_ns), ("BenchmarkCloneChainState", clone_ns), ("BenchmarkMinerBuildContext", miner_ns))
            return {"suite": "go", "metrics": {name: {"iterations": 1, "ns_per_op": ns, "b_per_op": 10.0, "allocs_per_op": 1.0} for name, ns in pairs}}
        with tempfile.TemporaryDirectory() as td:
            root, base, head = Path(td), Path(td) / "base", Path(td) / "head"
            write_json(base / "go_metrics.json", go_doc(100.0, 100.0, 100.0))
            (base / "rust_metrics.json").write_text("{broken-rust\n", encoding="utf-8")
            write_json(head / "rust_metrics.json", {"suite": "rust", "metrics": {"rubin_node_txpool/admit": {"ns_per_op": 500.0}}})
            write_json(head / "go_metrics.json", go_doc(120.0, 120.0, 125.0, 1000.0))
            doc, summary_text = self.run_compare(base, head, root / "pass_out", go_only="1"), (root / "pass_out" / "summary.md").read_text(encoding="utf-8")
            self.assertEqual((doc["input_issues"], "rust" in doc, list(doc["missing"]), doc["advisory_status"], [t["suite"] for t in doc["advisory_thresholds"]]), ([], False, ["go"], "pass", ["go", "go", "go"]))
            self.assertEqual(([(d["suite"], d["benchmark"], d["status"]) for d in doc["advisory"]], "rust" in summary_text.lower(), "Overall advisory status: `pass`" in summary_text), ([("go", "BenchmarkMempoolAddTx", "pass"), ("go", "BenchmarkMempoolRelayMetadata", "pass"), ("go", "BenchmarkCloneChainState", "pass")], False, True))
            write_json(head / "go_metrics.json", go_doc(121.0, 121.0, 126.0))
            doc_warn = self.run_compare(base, head, root / "warn_out", go_only="1")
            self.assertEqual((doc_warn["advisory_status"], [(d["benchmark"], d["status"]) for d in doc_warn["advisory"]]), ("warn", [("BenchmarkMempoolAddTx", "warn"), ("BenchmarkMempoolRelayMetadata", "warn"), ("BenchmarkCloneChainState", "warn")]))
            rust_names = ("rubin_node_txpool/admit", "rubin_node_txpool/relay_metadata", "rubin_node_chainstate_clone")
            write_json(base / "rust_metrics.json", {"suite": "rust", "metrics": {k: {"ns_per_op": 100.0} for k in rust_names}})
            write_json(head / "rust_metrics.json", {"suite": "rust", "metrics": {k: {"ns_per_op": 110.0} for k in rust_names}})
            doc_dual = self.run_compare(base, head, root / "dual_out", go_only="")
            self.assertEqual(("rust" in doc_dual, len(doc_dual["rust"]), [t["suite"] for t in doc_dual["advisory_thresholds"]]), (True, 3, ["go", "go", "go", "rust", "rust", "rust"]))
            ok_100 = '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0}}}'
            edge_cases = (("ovf", '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":1e-308}}}', '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":1e308}}}', False, None, "", "percent delta overflowed float range", "baseline metric is zero"), ("zero", '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":0.0}}}', ok_100, False, None, "", "baseline metric is zero", "overflowed"), ("int", ok_100, '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":' + ("1" + "0" * 309) + '}}}', False, None, "", "", ""), ("flt", ok_100, '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":1e309}}}', True, None, "", "", ""), ("dup", ok_100, '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0,"ns_per_op":120.0}}}', True, None, "", "", ""), ("surr_val", ok_100, '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":"\\ud800"}}}', True, None, "", "", ""), ("surr_key", ok_100, '{"suite":"go","metrics":{"\\ud800":{"ns_per_op":100.0}}}', True, None, "", "", ""), ("surr_dup", ok_100, '{"suite":"go","metrics":{"\\ud800":1,"\\ud800":2}}', True, None, "", "", ""), ("big_int", ok_100, '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":' + ("1" + "0" * 5000) + '}}}', True, {"PYTHONINTMAXSTRDIGITS": "0"}, "4300 digits", "", ""))
            for tag, b_raw, h_raw, has_issue, extra_env, needle, r_in, r_out in edge_cases:
                with self.subTest(edge=tag):
                    (base / "go_metrics.json").write_text(b_raw, encoding="utf-8")
                    (head / "go_metrics.json").write_text(h_raw, encoding="utf-8")
                    edge_out = root / f"edge_{tag}"
                    c_doc = self.run_compare(base, head, edge_out, go_only="1", extra_env=extra_env)
                    "\n".join(c_doc["input_issues"]).encode("utf-8")
                    item = next(d for d in c_doc["advisory"] if d["benchmark"] == "BenchmarkMempoolAddTx")
                    self.assertEqual((item["status"], item["delta_pct"], bool(c_doc["input_issues"]), needle in "\n".join(c_doc["input_issues"]), r_in in item["reason"], (not r_out) or (r_out not in item["reason"])), ("no_data", None, has_issue, True, True, True))
                    if extra_env:
                        self._assert_default_json_loads(edge_out / "delta.json")
            (base / "go_metrics.json").write_text(_nested_go_doc(64), encoding="utf-8")
            for d_val, exp_st, has_depth in ((64, "pass", False), (65, "no_data", True)):
                (head / "go_metrics.json").write_text(_nested_go_doc(d_val), encoding="utf-8")
                d_doc = self.run_compare(base, head, root / f"depth_{d_val}", go_only="1")
                self.assertEqual((d_doc["advisory_status"], "nesting depth" in "\n".join(d_doc["input_issues"]), bool(d_doc["input_issues"])), (exp_st, has_depth, has_depth))
            write_json(base / "go_metrics.json", go_doc(100.0, 100.0, 100.0))
            write_json(head / "go_metrics.json", go_doc(100.0, 100.0, 100.0))
            for tag, raw_rc, extra_env in (("big_int", "1" + "0" * 5000 + "\n", {"PYTHONINTMAXSTRDIGITS": "0"}), ("underscore", "1_0\n", None), ("arabic_digits", "\u0661\u0662\n", None)):
                with self.subTest(exit_code=tag):
                    (base / "exit_code.txt").write_text(raw_rc, encoding="utf-8")
                    rc_out = root / f"rc_{tag}"
                    rc_doc = self.run_compare(base, head, rc_out, go_only="1", extra_env=extra_env)
                    self.assertEqual((rc_doc["base_exit_code"] is None, rc_doc["advisory_status"], "malformed exit code" in "\n".join(rc_doc["input_issues"])), (True, "pass", True))
                    self._assert_default_json_loads(rc_out / "delta.json")

    def test_compare_rejects_invalid_go_only_and_aliased_directories(self):
        with tempfile.TemporaryDirectory() as td:
            root, base, head, alias = Path(td), Path(td) / "base", Path(td) / "head", Path(td) / "alias"
            base.mkdir()
            head.mkdir()
            alias.symlink_to(base)
            for b_dir, h_dir, go_only, needle in ((base, head, "bogus", "RUBIN_GO_ONLY"), (base, base, "1", "disjoint"), (base, alias, "1", "disjoint")):
                out = root / f"out_{needle}_{h_dir.name}"
                proc = self._run_cli(COMPARE, ["--base-dir", str(b_dir), "--head-dir", str(h_dir), "--summary", str(out / "s.md"), "--output", str(out / "d.json")], go_only=go_only)
                self.assertEqual((proc.returncode, (out / "d.json").exists(), needle in proc.stderr), (2, False, True))
            for tag, b_dir, h_dir in (("missing_base", root / "missing_base", head), ("missing_head", base, root / "missing_head")):
                out = root / f"out_{tag}"
                proc = self._run_cli(COMPARE, ["--base-dir", str(b_dir), "--head-dir", str(h_dir), "--summary", str(out / "s.md"), "--output", str(out / "d.json")], go_only="1")
                doc = json.loads((out / "d.json").read_text(encoding="utf-8"), parse_constant=_reject_const)
                self.assertEqual((proc.returncode, "Traceback" in proc.stderr, doc["advisory_status"], "missing artifact" in "\n".join(doc["input_issues"])), (0, False, "no_data", True), proc.stderr)

    def test_go_only_trend_excludes_rust_and_rejects_invalid_profile(self):
        with tempfile.TemporaryDirectory() as td:
            root, run_dir = Path(td), Path(td) / "head"
            write_json(run_dir / "go_metrics.json", {"suite": "go", "metrics": {"BenchmarkMempoolAddTx": {"ns_per_op": 100.0, "b_per_op": 10.0, "allocs_per_op": 1.0}}})
            write_json(run_dir / "rust_metrics.json", {"suite": "rust", "metrics": {"rubin_node_txpool/admit": {"ns_per_op": 100.0}}})
            write_json(run_dir / "combined_load_metrics.json", {"benchmark": "BenchmarkValidateBlockBasicCombinedLoad", "ns_per_op": 200.0, "b_per_op": 10.0, "allocs_per_op": 1.0})
            def run_trend(tag: str, go_only: str, extra_env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
                out_j, out_m = root / f"{tag}.json", root / f"{tag}.md"
                return self._run_cli(TREND, ["--run-dir", str(run_dir), "--output", str(out_j), "--summary", str(out_m), "--sha", "a" * 40, "--run-id", "1", "--run-attempt", "2"], go_only=go_only, extra_env=extra_env), out_j, out_m
            proc_go, go_j, go_m = run_trend("go", "1")
            doc_go, md_go = json.loads(go_j.read_text(encoding="utf-8")), go_m.read_text(encoding="utf-8")
            self.assertEqual((proc_go.returncode, list(doc_go["suites"]), doc_go["source_runs"][0]["suites_present"], doc_go["source_runs"][0]["missing_suites"], doc_go["source_runs"][0]["invalid_suites"], [c["suite"] for c in doc_go["low_noise_benchmark_candidates"]], "rust" in md_go.lower(), "combined_load" in md_go.lower()), (0, ["go"], ["go"], [], [], ["go", "go", "go"], False, False))
            proc_dual, dual_j, _ = run_trend("dual", "")
            doc_dual = json.loads(dual_j.read_text(encoding="utf-8"))
            self.assertEqual((proc_dual.returncode, sorted(doc_dual["suites"]), "rust" in {c["suite"] for c in doc_dual["low_noise_benchmark_candidates"]}), (0, ["combined_load", "go", "rust"], True))
            (run_dir / "go_metrics.json").unlink()
            (run_dir / "rust_metrics.json").write_text("{broken\n", encoding="utf-8")
            proc_miss, miss_j, _ = run_trend("miss", "1")
            doc_miss = json.loads(miss_j.read_text(encoding="utf-8"))
            self.assertEqual((proc_miss.returncode, doc_miss["source_runs"][0]["missing_suites"], doc_miss["source_runs"][0]["invalid_suites"]), (0, ["go"], []))
            proc_bad, bad_j, _ = run_trend("bad", "bogus")
            self.assertEqual((proc_bad.returncode, bad_j.exists(), "RUBIN_GO_ONLY" in proc_bad.stderr), (2, False, True))
            bad_docs = (*((f"inv_{i}", '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":' + v + '}}}', None, "") for i, v in enumerate(("NaN", '"NaN"', "1e309", "1" + "0" * 309, "true", "-1.0", "{}"))), ("inv_dup", '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0,"ns_per_op":110.0}}}', None, ""), ("inv_neg", '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0,"b_per_op":-1.0}}}', None, ""), ("inv_sk", '{"suite":"go","metrics":{"\\ud800":{"ns_per_op":100.0}}}', None, ""), ("inv_sd", '{"suite":"go","metrics":{"\\ud800":1,"\\ud800":2}}', None, ""), ("inv_mix", '{"suite":"go","metrics":{"BenchmarkCloneChainState":{"ns_per_op":100.0},"BenchmarkMempoolAddTx":{"ns_per_op":-1.0}}}', None, ""), ("inv_big_int", '{"suite":"go","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":' + ("1" + "0" * 5000) + '}}}', {"PYTHONINTMAXSTRDIGITS": "0"}, "4300 digits"))
            for tag, raw_doc, extra_env, needle in bad_docs:
                with self.subTest(bad_trend=tag):
                    (run_dir / "go_metrics.json").write_text(raw_doc, encoding="utf-8")
                    proc_inv, inv_j, inv_m = run_trend(tag, "1", extra_env=extra_env)
                    doc_inv = json.loads(inv_j.read_text(encoding="utf-8"), parse_constant=_reject_const) if inv_j.is_file() else {}
                    inv_list = doc_inv.get("source_runs", [{}])[0].get("invalid_suites", [])
                    self.assertEqual((proc_inv.returncode, inv_j.is_file(), inv_m.is_file(), "Traceback" in proc_inv.stderr, doc_inv.get("suites"), doc_inv.get("source_runs", [{}])[0].get("suites_present"), len(inv_list), needle in inv_list[0]["reason"] if inv_list else False), (0, True, True, False, {}, [], 1, True), proc_inv.stderr)
                    inv_list[0]["reason"].encode("utf-8")
                    if extra_env:
                        self._assert_default_json_loads(inv_j)
            for d_val, exp_p, exp_i in ((64, ["go"], False), (65, [], True)):
                (run_dir / "go_metrics.json").write_text(_nested_go_doc(d_val), encoding="utf-8")
                p_d, j_d, _ = run_trend(f"d{d_val}", "1")
                d_doc = json.loads(j_d.read_text(encoding="utf-8"), parse_constant=_reject_const)
                self.assertEqual((p_d.returncode, d_doc["source_runs"][0]["suites_present"], bool(d_doc["source_runs"][0]["invalid_suites"]), "nesting depth" in "".join(x["reason"] for x in d_doc["source_runs"][0]["invalid_suites"]), "go" in d_doc["suites"]), (0, exp_p, exp_i, exp_i, not exp_i))
            for tag, (v0, v1), exp_med, exp_var in (("var_ovf", (0.0, 1e200), 5e199, None), ("med_ovf", (1e308, 1e308), 1e308, 0.0), ("med_exact", (283.47573687258654, 938.5967738827621), 611.0362553776744, ...)):
                with self.subTest(overflow=tag):
                    d0, d1, out_j, out_m = root / f"{tag}_0", root / f"{tag}_1", root / f"{tag}.json", root / f"{tag}.md"
                    write_json(d0 / "go_metrics.json", {"suite": "go", "metrics": {"BenchmarkMempoolAddTx": {"ns_per_op": v0}}})
                    write_json(d1 / "go_metrics.json", {"suite": "go", "metrics": {"BenchmarkMempoolAddTx": {"ns_per_op": v1}}})
                    proc = self._run_cli(TREND, ["--run-dir", str(d0), "--run-dir", str(d1), "--output", str(out_j), "--summary", str(out_m), "--sha", "a" * 40], go_only="1")
                    summary = json.loads(out_j.read_text(encoding="utf-8"), parse_constant=_reject_const)["suites"]["go"]["BenchmarkMempoolAddTx"]["ns_per_op"] if out_j.is_file() else {}
                    var_ok = isinstance(summary.get("variance"), float) if exp_var is ... else (summary.get("variance") == exp_var)
                    self.assertEqual((proc.returncode, out_j.is_file(), out_m.is_file(), "Traceback" in proc.stderr, "variance" in summary, summary.get("median"), var_ok), (0, True, True, False, True, exp_med, True), proc.stderr)
            write_json(run_dir / "rust_metrics.json", {"suite": "rust", "metrics": {"rubin_node_txpool/admit": {"ns_per_op": 100.0}}})
            write_json(run_dir / "combined_load_metrics.json", {"benchmark": "BenchmarkValidateBlockBasicCombinedLoad", "ns_per_op": 200.0, "b_per_op": 10.0, "allocs_per_op": 1.0})
            (run_dir / "go_metrics.json").write_text("[]", encoding="utf-8")
            p_arr, j_arr, _ = run_trend("dual_go_arr", "")
            d_arr = json.loads(j_arr.read_text(encoding="utf-8"), parse_constant=_reject_const)
            self.assertEqual((p_arr.returncode, "Traceback" in p_arr.stderr, sorted(d_arr["suites"]), d_arr["source_runs"][0]["suites_present"], [x["suite"] for x in d_arr["source_runs"][0]["invalid_suites"]]), (0, False, ["combined_load", "rust"], ["rust", "combined_load"], ["go"]), p_arr.stderr)
            write_json(run_dir / "go_metrics.json", {"suite": "go", "metrics": {"BenchmarkMempoolAddTx": {"ns_per_op": 100.0}}})
            bad_combined = ("{}", '{"benchmark":"","ns_per_op":100.0}', '{"benchmark":123,"ns_per_op":100.0}', '{"benchmark":"BenchmarkValidateBlockBasicCombinedLoad","ns_per_op":null}', '{"benchmark":"BenchmarkValidateBlockBasicCombinedLoad","ns_per_op":100.0,"b_per_op":-1.0}', '{"benchmark":"BenchmarkValidateBlockBasicCombinedLoad","ns_per_op":100.0,"b_per_op":"bad"}', "[]")
            for idx, raw_cl in enumerate(bad_combined):
                with self.subTest(bad_combined=idx):
                    (run_dir / "combined_load_metrics.json").write_text(raw_cl, encoding="utf-8")
                    p_cl, j_cl, _ = run_trend(f"dual_cl_{idx}", "")
                    d_cl = json.loads(j_cl.read_text(encoding="utf-8"), parse_constant=_reject_const)
                    self.assertEqual((p_cl.returncode, "Traceback" in p_cl.stderr, "combined_load" in d_cl["suites"], "combined_load" in d_cl["source_runs"][0]["suites_present"], "combined_load" in [x["suite"] for x in d_cl["source_runs"][0]["invalid_suites"]], sorted(d_cl["suites"])), (0, False, False, False, True, ["go", "rust"]), p_cl.stderr)

    def test_unterminated_escaped_quote_json_rejected_linearly(self):
        payload, depth65_after_bs = '"\\' * 10000, '{"suite":"go","note":"\\\\","pad":' + '{"a":' * 64 + "1" + "}" * 64 + "}"
        in_str_braces = '{"suite":"go","note":"\\"' + "{" * 70 + '","metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0},"BenchmarkMempoolRelayMetadata":{"ns_per_op":100.0},"BenchmarkCloneChainState":{"ns_per_op":100.0}}}'
        with tempfile.TemporaryDirectory() as td:
            root, base, head = Path(td), Path(td) / "base", Path(td) / "head"
            base.mkdir()
            head.mkdir()
            (base / "go_metrics.json").write_text(in_str_braces, encoding="utf-8")
            (head / "go_metrics.json").write_text(payload, encoding="utf-8")
            t0 = time.monotonic()
            c_doc = self.run_compare(base, head, root / "cmp", go_only="1")
            cmp_elapsed, out_j, t1 = time.monotonic() - t0, root / "trend.json", time.monotonic()
            t_proc = self._run_cli(TREND, ["--run-dir", str(head), "--output", str(out_j), "--summary", str(root / "trend.md")], go_only="1")
            trend_elapsed, t_doc = time.monotonic() - t1, json.loads(out_j.read_text(encoding="utf-8"), parse_constant=_reject_const)
            (head / "go_metrics.json").write_text(depth65_after_bs, encoding="utf-8")
            d_doc, d65_j = self.run_compare(base, head, root / "d65", go_only="1"), root / "d65_trend.json"
            td65_proc = self._run_cli(TREND, ["--run-dir", str(head), "--output", str(d65_j), "--summary", str(root / "d65_trend.md")], go_only="1")
            td65_doc = json.loads(d65_j.read_text(encoding="utf-8"), parse_constant=_reject_const)
            (head / "go_metrics.json").write_text(in_str_braces, encoding="utf-8")
            ok_doc, ok_j = self.run_compare(base, head, root / "ok", go_only="1"), root / "ok_trend.json"
            tok_proc = self._run_cli(TREND, ["--run-dir", str(head), "--output", str(ok_j), "--summary", str(root / "ok_trend.md")], go_only="1")
            tok_doc = json.loads(ok_j.read_text(encoding="utf-8"), parse_constant=_reject_const)
        inv, inv65 = t_doc["source_runs"][0]["invalid_suites"], td65_doc["source_runs"][0]["invalid_suites"]
        self.assertEqual((c_doc["advisory_status"], "malformed JSON" in "\n".join(c_doc["input_issues"]), cmp_elapsed < 1.0, t_proc.returncode, t_doc["suites"], len(inv), "malformed metric JSON" in inv[0]["reason"], trend_elapsed < 1.0), ("no_data", True, True, 0, {}, 1, True, True), f"cmp={cmp_elapsed:.3f}s trend={trend_elapsed:.3f}s")
        self.assertEqual((d_doc["advisory_status"], "nesting depth" in "\n".join(d_doc["input_issues"]), ok_doc["advisory_status"], ok_doc["input_issues"]), ("no_data", True, "pass", []))
        self.assertEqual((td65_proc.returncode, td65_doc["suites"], len(inv65), "nesting depth" in inv65[0]["reason"] if inv65 else False), (0, {}, 1, True), td65_proc.stderr)
        self.assertEqual((tok_proc.returncode, tok_doc["source_runs"][0]["suites_present"], tok_doc["source_runs"][0]["invalid_suites"], "go" in tok_doc["suites"]), (0, ["go"], [], True), tok_proc.stderr)
        big_payload = '"\\' * 20000
        cmp_mod, tr_mod = load_module(COMPARE, "cmp_depth_lin"), load_module(TREND, "tr_depth_lin")
        t_cmp = time.monotonic()
        cmp_mod._check_json_depth(big_payload)
        cmp_lin = time.monotonic() - t_cmp
        t_tr = time.monotonic()
        tr_mod._check_json_depth(big_payload)
        tr_lin = time.monotonic() - t_tr
        self.assertEqual((cmp_lin < 0.05, tr_lin < 0.05), (True, True), f"cmp_lin={cmp_lin:.4f}s tr_lin={tr_lin:.4f}s")

    def test_array_depth_boundaries_enforced_in_compare_and_trend(self):
        metrics_tail = ',"metrics":{"BenchmarkMempoolAddTx":{"ns_per_op":100.0},"BenchmarkMempoolRelayMetadata":{"ns_per_op":100.0},"BenchmarkCloneChainState":{"ns_per_op":100.0}}}'
        arr64 = '{"suite":"go","pad":' + "[" * 63 + "0" + "]" * 63 + metrics_tail
        arr65 = '{"suite":"go","pad":' + "[" * 64 + "0" + "]" * 64 + metrics_tail
        flat70 = '{"suite":"go","pad":[' + "[]," * 69 + "[]]" + metrics_tail
        with tempfile.TemporaryDirectory() as td:
            root, base, head = Path(td), Path(td) / "base", Path(td) / "head"
            base.mkdir()
            head.mkdir()
            (base / "go_metrics.json").write_text(arr64, encoding="utf-8")
            cases = (("arr64", arr64, True), ("arr65", arr65, False), ("flat70", flat70, True))
            for tag, raw, expect_ok in cases:
                with self.subTest(case=tag):
                    (head / "go_metrics.json").write_text(raw, encoding="utf-8")
                    cmp_out, tr_j, tr_m = root / f"cmp_{tag}", root / f"tr_{tag}.json", root / f"tr_{tag}.md"
                    c_proc = self._run_cli(COMPARE, ["--base-dir", str(base), "--head-dir", str(head), "--summary", str(cmp_out / "s.md"), "--output", str(cmp_out / "d.json")], go_only="1")
                    c_doc = json.loads((cmp_out / "d.json").read_text(encoding="utf-8"), parse_constant=_reject_const)
                    t_proc = self._run_cli(TREND, ["--run-dir", str(head), "--output", str(tr_j), "--summary", str(tr_m)], go_only="1")
                    t_doc = json.loads(tr_j.read_text(encoding="utf-8"), parse_constant=_reject_const)
                    run0 = t_doc["source_runs"][0]
                    inv = run0["invalid_suites"]
                    if expect_ok:
                        self.assertEqual((c_proc.returncode, c_doc["advisory_status"], c_doc["input_issues"]), (0, "pass", []), c_proc.stderr)
                        self.assertEqual((t_proc.returncode, run0["suites_present"], inv, "go" in t_doc["suites"]), (0, ["go"], [], True), t_proc.stderr)
                    else:
                        self.assertEqual((c_proc.returncode, c_doc["advisory_status"], "nesting depth" in "\n".join(c_doc["input_issues"])), (0, "no_data", True), c_proc.stderr)
                        self.assertEqual((t_proc.returncode, t_doc["suites"], len(inv), "nesting depth" in inv[0]["reason"] if inv else False), (0, {}, 1, True), t_proc.stderr)


if __name__ == "__main__":
    unittest.main()
