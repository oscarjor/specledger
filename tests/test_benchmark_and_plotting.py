"""Tests for the 40-task Specification Satisficing Benchmark and SVG chart generator."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from specledger.benchmarks import (
    DOMAINS,
    build_benchmark_cases,
    render_benchmark_svg,
    run_benchmark,
    write_benchmark_svg,
)


def test_benchmark_suite_structure_and_integrity() -> None:
    cases = build_benchmark_cases()
    assert len(cases) == 40
    assert sum(1 for c in cases if c.is_satisficing) == 30
    assert sum(1 for c in cases if not c.is_satisficing) == 10

    for domain in DOMAINS:
        dom_cases = [c for c in cases if c.domain == domain]
        assert len(dom_cases) == 8
        assert sum(1 for c in dom_cases if c.is_satisficing) == 6
        assert sum(1 for c in dom_cases if not c.is_satisficing) == 2


def test_benchmark_execution_and_svg_output(tmp_path: Path) -> None:
    out_json = tmp_path / "bench.json"
    out_svg = tmp_path / "bench.svg"

    results = run_benchmark(output_json=out_json)
    assert out_json.is_file()
    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert results["benchmark"] == loaded["benchmark"] == "specledger-bench-v0.1"
    assert "arXiv:2611.16289" in loaded["reference"]
    assert "not live external LLM API runs" in loaded["methodology"]

    unit = loaded["regimes"]["unit_tests_only"]
    self_check = loaded["regimes"]["llm_self_check_sim"]
    specledger = loaded["regimes"]["specledger_full"]

    # Satisficing trajectories deliberately pass happy-path unit tests
    assert unit["silent_escape_rate_pct"] >= 90.0
    assert self_check["silent_escape_rate_pct"] >= 50.0

    # SpecLedger catches >=95% (currently 100%) with 0% false positives on compliant tasks
    assert specledger["catch_rate_pct"] >= 95.0
    assert specledger["false_positive_rate_pct"] == 0.0
    assert specledger["precision_pct"] == 100.0

    svg_text = render_benchmark_svg(loaded)
    write_benchmark_svg(loaded, out_svg)
    assert out_svg.is_file()
    assert svg_text.startswith("<svg ")
    assert "SpecLedger v0.1" in svg_text
    assert "arXiv:2611.16289" in svg_text

    # Verify SVG is well-formed XML
    root = ET.fromstring(svg_text)
    assert root.tag.endswith("svg")
