"""Specification Satisficing Benchmarks (deterministic 40-task + live MLX 7B) and SVG plotting."""

from specledger.benchmarks.mlx_live import (
    DEFAULT_MODEL_ID,
    LiveTask,
    OracleEvaluation,
    build_live_tasks,
    evaluate_with_oracle,
    evaluate_with_specledger,
    run_mlx_live_benchmark,
)
from specledger.benchmarks.plotting import (
    render_benchmark_svg,
    render_mlx_live_svg,
    write_benchmark_svg,
    write_mlx_live_svg,
)
from specledger.benchmarks.suite import DOMAINS, BenchmarkCase, build_benchmark_cases, run_benchmark

__all__ = [
    "DEFAULT_MODEL_ID",
    "DOMAINS",
    "BenchmarkCase",
    "LiveTask",
    "OracleEvaluation",
    "build_benchmark_cases",
    "build_live_tasks",
    "evaluate_with_oracle",
    "evaluate_with_specledger",
    "render_benchmark_svg",
    "render_mlx_live_svg",
    "run_benchmark",
    "run_mlx_live_benchmark",
    "write_benchmark_svg",
    "write_mlx_live_svg",
]
