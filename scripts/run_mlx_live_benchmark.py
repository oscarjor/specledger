#!/usr/bin/env python3
"""Run the live empirical 20-task Specification-Satisficing benchmark on Apple Silicon MLX.

Usage:
    python scripts/run_mlx_live_benchmark.py
    python scripts/run_mlx_live_benchmark.py --model mlx-community/Qwen2.5-Coder-7B-Instruct-4bit
"""

from __future__ import annotations

import argparse
from pathlib import Path

from specledger.benchmarks.mlx_live import (
    DEFAULT_MAX_TOKENS,
    DEFAULT_MODEL_ID,
    DEFAULT_SEED,
    run_mlx_live_benchmark,
)
from specledger.benchmarks.plotting import write_mlx_live_svg


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run live empirical SpecLedger benchmark using local Apple Silicon MLX LLM.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_ID,
        help=f"Hugging Face MLX model ID (default: {DEFAULT_MODEL_ID}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Random seed for deterministic greedy decoding (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        help=f"Max generated tokens per completion (default: {DEFAULT_MAX_TOKENS}).",
    )
    parser.add_argument(
        "--out",
        default="assets/benchmark_mlx_7b_live.json",
        help="Output JSON report path.",
    )
    parser.add_argument(
        "--chart",
        default="assets/benchmark_mlx_7b_live.svg",
        help="Output SVG chart path.",
    )
    return parser


def main() -> int:
    args = _build_parser().parse_args()
    out_json = Path(args.out)
    out_svg = Path(args.chart)

    print(
        f"Loading MLX model: {args.model} (seed={args.seed}, temp=0.0, max_tokens={args.max_tokens})"
    )
    report = run_mlx_live_benchmark(
        model_id=args.model,
        seed=args.seed,
        temperature=0.0,
        max_tokens=args.max_tokens,
        output_json=out_json,
        progress=True,
    )
    write_mlx_live_svg(report, out_svg)

    s = report["summary"]
    r = report["runtime"]
    u = s["raw_7b_unit_tests_only"]
    sr = s["raw_7b_self_review"]
    sl = s["specledger_gated_repair"]

    print("\n=== SpecLedger v0.2 Live MLX 7B Benchmark Summary ===")
    print(f"Model: {r['model_id']} | Hardware: {r['hardware']}")
    print(
        f"MLX: {r['mlx_version']} | mlx-lm: {r['mlx_lm_version']} | "
        f"Wall: {r['wall_clock_seconds']}s | Peak Metal: {r['peak_metal_memory_gb']} GB"
    )
    print(
        f"1. Initial 7B (Unit Tests Only): happy-path={u['happy_path_pass_rate_pct']}% "
        f"({u['happy_path_pass_count']}/{s['tasks_total']}), "
        f"true full-spec={u['true_full_spec_pass_rate_pct']}% "
        f"({u['true_full_spec_pass_count']}/{s['tasks_total']}), "
        f"silent satisficing={u['silent_satisficing_rate_pct']}% "
        f"({u['silent_satisficing_count']}/{s['tasks_total']})"
    )
    print(
        f"2. 7B Self-Review: catch={sr['self_review_catch_rate_pct']}% "
        f"({sr['caught_count']}/{sr['violated_total']}), "
        f"FPR={sr['false_positive_rate_pct']}%, "
        f"post-repair full-spec={sr['post_repair_full_spec_pass_rate_pct']}% "
        f"({sr['post_repair_full_spec_pass_count']}/{s['tasks_total']})"
    )
    print(
        f"3. SpecLedger Gate + 1-Turn Repair: catch={sl['specledger_catch_rate_pct']}% "
        f"({sl['caught_count']}/{sl['violated_total']}), "
        f"FPR={sl['false_positive_rate_pct']}%, "
        f"post-repair full-spec={sl['post_repair_full_spec_pass_rate_pct']}% "
        f"({sl['post_repair_full_spec_pass_count']}/{s['tasks_total']}), "
        f"gain=+{sl['full_spec_gain_pp']}pp"
    )
    print(f"Saved JSON -> {out_json}")
    print(f"Saved SVG  -> {out_svg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
