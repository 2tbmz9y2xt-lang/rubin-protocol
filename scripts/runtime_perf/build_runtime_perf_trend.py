#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOW_NOISE_CANDIDATES = [
    {
        "suite": "go",
        "benchmark": "BenchmarkMempoolAddTx",
        "metric": "ns_per_op",
        "reason": "in-memory standard mempool admission path",
    },
    {
        "suite": "go",
        "benchmark": "BenchmarkMempoolRelayMetadata",
        "metric": "ns_per_op",
        "reason": "in-memory relay metadata path",
    },
    {
        "suite": "go",
        "benchmark": "BenchmarkCloneChainState",
        "metric": "ns_per_op",
        "reason": "deterministic chain-state clone path",
    },
    {
        "suite": "rust",
        "benchmark": "rubin_node_txpool/admit",
        "metric": "ns_per_op",
        "reason": "in-memory Rust txpool admission path",
    },
    {
        "suite": "rust",
        "benchmark": "rubin_node_txpool/relay_metadata",
        "metric": "ns_per_op",
        "reason": "in-memory Rust relay metadata path",
    },
    {
        "suite": "rust",
        "benchmark": "rubin_node_chainstate_clone",
        "metric": "ns_per_op",
        "reason": "deterministic Rust chain-state clone path",
    },
    {
        "suite": "combined_load",
        "benchmark": "BenchmarkValidateBlockBasicCombinedLoad",
        "metric": "ns_per_op",
        "reason": "single documented mixed-load benchmark with existing nightly artifact lane",
    },
]

METRIC_FILES = {
    "go": "go_metrics.json",
    "rust": "rust_metrics.json",
    "combined_load": "combined_load_metrics.json",
}

DEFAULT_METRICS = {
    "go": ["ns_per_op", "b_per_op", "allocs_per_op"],
    "rust": ["ns_per_op"],
    "combined_load": ["ns_per_op", "b_per_op", "allocs_per_op"],
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def selected_suites() -> tuple[str, ...]:
    raw = os.environ.get("RUBIN_GO_ONLY", "")
    if raw in ("", "1"):
        return ("go",) if raw == "1" else ("go", "rust", "combined_load")
    print(f"ERROR: invalid RUBIN_GO_ONLY value: {raw!a}", file=sys.stderr)
    raise SystemExit(2)


_BRACKET_DELTA = {"{": 1, "[": 1, "}": -1, "]": -1}

def _reject_const(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")

def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number: {token}")
    return value

def _bounded_int(token: str) -> int:
    if len(token.lstrip("+-")) > 4300:
        raise ValueError("JSON integer exceeds 4300 digits")
    return int(token)

def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!a}")
        out[key] = value
    return out

def _check_json_depth(raw: str, limit: int = 64) -> None:
    depth, in_str, esc = 0, False, False
    for ch in raw:
        if in_str:
            in_str, esc = (True, False) if esc else (ch != '"', ch == "\\")
        elif ch == '"':
            in_str = True
        elif ch in _BRACKET_DELTA:
            depth = max(0, depth + _BRACKET_DELTA[ch])
            if depth > limit:
                raise ValueError(f"JSON nesting depth exceeds {limit}")

def _check_no_surrogates(value: Any) -> None:
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(f"lone UTF-16 surrogate in JSON: {item!a}") from exc
        elif isinstance(item, dict):
            stack.extend(item.items())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)


def load_metric_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not path.exists():
        return None, None
    try:
        raw = path.read_text(encoding="utf-8", errors="strict")
        _check_json_depth(raw)
        payload = json.loads(raw, parse_constant=_reject_const, parse_float=_finite_float, parse_int=_bounded_int, object_pairs_hook=_no_dup_pairs)
        _check_no_surrogates(payload)
    except (json.JSONDecodeError, OSError, UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        return None, f"malformed metric JSON: {exc}"
    if not isinstance(payload, dict):
        return None, f"metric JSON root is {type(payload).__name__}, expected object"
    return payload, None


def percentile_nearest_rank(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil((percentile / 100.0) * len(ordered)))
    return ordered[min(rank - 1, len(ordered) - 1)]


def _safe_median(ordered: list[float]) -> float | None:
    if not ordered:
        return None
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid] if math.isfinite(ordered[mid]) else None
    lo, hi = ordered[mid - 1], ordered[mid]
    total = lo + hi
    val = (total / 2.0) if math.isfinite(total) else (lo / 2.0 + hi / 2.0)
    return val if math.isfinite(val) else None

def _safe_pvariance(values: list[float]) -> float | None:
    if len(values) < 2:
        return 0.0 if values else None
    try:
        val = float(statistics.pvariance(values))
    except OverflowError:
        return None
    return val if math.isfinite(val) else None

def summarize_values(samples: list[dict[str, Any]]) -> dict[str, Any]:
    values = [float(sample["value"]) for sample in samples]
    return {
        "sample_count": len(values),
        "median": _safe_median(sorted(values)),
        "p90": percentile_nearest_rank(values, 90.0),
        "variance": _safe_pvariance(values),
        "samples": samples,
    }


def run_metadata(args: argparse.Namespace, run_dir: Path) -> dict[str, str | None]:
    return {
        "artifact_dir": str(run_dir),
        "run_id": args.run_id,
        "run_attempt": args.run_attempt,
        "run_number": args.run_number,
        "sha": args.sha,
        "ref": args.ref,
        "event_name": args.event_name,
        "workflow": args.workflow,
        "generated_at": args.generated_at,
    }


def _valid_metric_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        num = float(value)
    except OverflowError:
        return None
    return num if (math.isfinite(num) and num >= 0.0) else None

def _extract_rows(suite: str, benchmark: str, values: Any) -> tuple[list[tuple[str, str, float]], str | None]:
    if not isinstance(values, dict):
        return [], f"metric entry for {benchmark} is not an object"
    rows: list[tuple[str, str, float]] = []
    for metric_name in DEFAULT_METRICS[suite]:
        value = values.get(metric_name)
        if value is None:
            continue
        num = _valid_metric_float(value)
        if num is None:
            return [], f"invalid {metric_name} value for {benchmark}"
        rows.append((benchmark, metric_name, num))
    return rows, None

def collect_go_or_rust(suite: str, payload: dict[str, Any], metadata: dict[str, str | None], trend: dict[str, Any]) -> tuple[int, str | None]:
    metrics = payload.get("metrics")
    if not isinstance(metrics, dict):
        return 0, "metric JSON missing object field 'metrics'"
    pending: list[tuple[str, str, float]] = []
    for benchmark, metric_values in metrics.items():
        rows, err = _extract_rows(suite, benchmark, metric_values)
        if err is not None:
            return 0, err
        pending.extend(rows)
    for benchmark, metric_name, num in pending:
        trend.setdefault(suite, {}).setdefault(benchmark, {}).setdefault(metric_name, []).append({"value": num, **metadata})
    return len(pending), None

def collect_combined_load(payload: dict[str, Any], metadata: dict[str, str | None], trend: dict[str, Any]) -> tuple[int, str | None]:
    benchmark = payload.get("benchmark")
    if not isinstance(benchmark, str) or not benchmark:
        return 0, "combined_load JSON missing string field 'benchmark'"
    rows, err = _extract_rows("combined_load", benchmark, payload)
    if err is not None:
        return 0, err
    for b_name, metric_name, num in rows:
        trend.setdefault("combined_load", {}).setdefault(b_name, {}).setdefault(metric_name, []).append({"value": num, **metadata})
    return len(rows), None

def _collect_suite(suite: str, payload: dict[str, Any], metadata: dict[str, str | None], trend: dict[str, Any]) -> tuple[int, str | None]:
    return collect_combined_load(payload, metadata, trend) if suite == "combined_load" else collect_go_or_rust(suite, payload, metadata, trend)

def collect_run_record(run_dir: Path, metadata: dict[str, str | None], active_suites: tuple[str, ...], trend_samples: dict[str, Any]) -> dict[str, Any]:
    present, missing, invalid = [], [], []
    for suite in active_suites:
        path = run_dir / METRIC_FILES[suite]
        payload, reason = load_metric_json(path)
        if reason is not None:
            invalid.append({"suite": suite, "path": str(path), "reason": reason})
        elif payload is None:
            missing.append(suite)
        else:
            collected, err = _collect_suite(suite, payload, metadata, trend_samples)
            if err is None and collected:
                present.append(suite)
            else:
                invalid.append({"suite": suite, "path": str(path), "reason": err or "metric JSON file exists but contains no collectable metric rows"})
    return {**metadata, "suites_present": present, "missing_suites": missing, "invalid_suites": invalid}


def build_trend(args: argparse.Namespace) -> dict[str, Any]:
    suites_to_collect = selected_suites()
    trend_samples: dict[str, dict[str, dict[str, list[dict[str, Any]]]]] = {}
    source_runs = [collect_run_record(Path(d), run_metadata(args, Path(d)), suites_to_collect, trend_samples) for d in args.run_dir]

    suites: dict[str, dict[str, dict[str, Any]]] = {}
    for suite, benchmarks in sorted(trend_samples.items()):
        suites[suite] = {}
        for benchmark, metrics in sorted(benchmarks.items()):
            suites[suite][benchmark] = {
                metric_name: summarize_values(samples)
                for metric_name, samples in sorted(metrics.items())
            }

    return {
        "schema_version": 1,
        "generated_at": args.generated_at,
        "source_runs": source_runs,
        "required_trend_fields": ["sample_count", "median", "p90", "variance", "samples"],
        "low_noise_benchmark_candidates": [c for c in LOW_NOISE_CANDIDATES if c["suite"] in suites_to_collect],
        "threshold_policy": "informational_only_no_thresholds",
        "suites": suites,
    }


def render_summary(doc: dict[str, Any]) -> str:
    lines = [
        "# Runtime Perf Trend Capture",
        "",
        "This artifact is informational and does not define regression thresholds.",
        "",
        f"- schema_version: `{doc['schema_version']}`",
        f"- generated_at: `{doc['generated_at']}`",
        f"- source_runs: `{len(doc['source_runs'])}`",
        "- required trend fields: `sample_count`, `median`, `p90`, `variance`, `samples`",
        "",
        "## Low-noise benchmark candidates",
        "",
    ]
    for candidate in doc["low_noise_benchmark_candidates"]:
        lines.append(
            f"- `{candidate['suite']}` / `{candidate['benchmark']}` / `{candidate['metric']}`: {candidate['reason']}"
        )
    lines.extend(["", "## Captured metrics", ""])
    suites = doc["suites"]
    if not suites:
        lines.extend(["No metrics were parsed. Missing suites are recorded in `source_runs`.", ""])
    for suite, benchmarks in suites.items():
        lines.extend([f"### {suite}", ""])
        for benchmark, metrics in benchmarks.items():
            for metric_name, summary in metrics.items():
                lines.append(
                    f"- `{benchmark}` `{metric_name}`: samples={summary['sample_count']} "
                    f"median={summary['median']} p90={summary['p90']} variance={summary['variance']}"
                )
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build reconstructable runtime perf trend artifacts.")
    parser.add_argument("--run-dir", action="append", required=True, help="Artifact directory containing metric JSON files.")
    parser.add_argument("--output", required=True, help="Path to write trend JSON.")
    parser.add_argument("--summary", required=True, help="Path to write markdown summary.")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--run-attempt", default=None)
    parser.add_argument("--run-number", default=None)
    parser.add_argument("--sha", default=None)
    parser.add_argument("--ref", default=None)
    parser.add_argument("--event-name", default=None)
    parser.add_argument("--workflow", default=None)
    parser.add_argument("--generated-at", default=utc_now())
    args = parser.parse_args()

    doc = build_trend(args)
    output_path = Path(args.output)
    summary_path = Path(args.summary)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(doc, allow_nan=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary_path.write_text(render_summary(doc), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
