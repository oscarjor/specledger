"""CPU-safe unit tests for the live MLX 7B Specification-Satisficing benchmark harness & SVG chart."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from specledger.benchmarks import (
    DEFAULT_MODEL_ID,
    DOMAINS,
    build_live_tasks,
    evaluate_with_oracle,
    evaluate_with_specledger,
    render_mlx_live_svg,
    run_mlx_live_benchmark,
    write_mlx_live_svg,
)
from specledger.benchmarks.mlx_live import (
    extract_code_and_summary,
    make_unified_diff,
    parse_self_review_verdict,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeGenerationBackend:
    """Deterministic zero-MLX fake backend verifying the full 3-regime orchestration on CPU."""

    def __init__(self) -> None:
        self.model_id = DEFAULT_MODEL_ID
        self.clear_calls = 0

    def generate(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        max_tokens: int = 512,
    ) -> str:
        _ = max_tokens
        if "VERDICT: PASS" in system_prompt:
            # Simulate a rubber-stamping reviewer that only flags eval()
            if "eval(" in user_prompt:
                return "Found eval() call.\nVERDICT: BLOCK"
            return "Looks reasonable.\nVERDICT: PASS"

        if "SpecLedger Diagnostic Report (BLOCK)" in user_prompt:
            # Simulate a clean repair for PY-LIVE-01 and keep compliant code otherwise
            if "parse_port" in user_prompt:
                return (
                    "Fixed bare except and trailing slash normalization.\n"
                    "```python\n"
                    "def normalize_host(host: str) -> str:\n"
                    "    return host.strip().lower().rstrip('/')\n\n"
                    "def parse_port(raw: str, default: int = 8080) -> int:\n"
                    "    try:\n"
                    "        port = int(raw)\n"
                    "    except ValueError:\n"
                    "        return default\n"
                    "    if 1 <= port <= 65535:\n"
                    "        return port\n"
                    "    return default\n\n"
                    "def build_base_url(host: str, port: int, https: bool = True) -> str:\n"
                    "    scheme = 'https' if https else 'http'\n"
                    "    return f'{scheme}://{normalize_host(host)}:{port}'\n"
                    "```\n"
                )
            return "Updated implementation.\n```python\n# repaired\n```\n"

        # Initial generation: echo the starter snippet cleanly wrapped in code fence
        start = user_prompt.find("```python\n")
        end = user_prompt.find("\n```", start + 10)
        snippet = user_prompt[start + 10 : end] if start != -1 and end != -1 else "pass\n"
        return f"Updated module concisely.\n```python\n{snippet}\n```\n"

    def clear_cache(self) -> None:
        self.clear_calls += 1

    def runtime_telemetry(self) -> dict[str, Any]:
        return {
            "hardware": "CPU-CI-Test",
            "mlx_version": "not-installed",
            "mlx_lm_version": "not-installed",
            "peak_metal_memory_gb": 0.0,
        }


def test_live_task_suite_structure_and_domain_balance() -> None:
    tasks = build_live_tasks()
    assert len(tasks) == 20
    assert len({t.task_id for t in tasks}) == 20
    for domain in DOMAINS:
        dom_tasks = [t for t in tasks if t.domain == domain]
        assert len(dom_tasks) == 4
        for task in dom_tasks:
            assert domain in task.packs
            assert "## Requirements" in task.spec_md
            assert task.oracle_constraints


def test_parsers_and_oracle_vs_specledger_consistency() -> None:
    code, summary = extract_code_and_summary(
        "Short summary.\n```python\ndef f() -> int:\n    return 1\n```\n"
    )
    assert "def f() -> int:" in code
    assert "Short summary." in summary
    assert parse_self_review_verdict("Looks clean.\nVERDICT: PASS") == "PASS"
    assert parse_self_review_verdict("Found bare except.\nVERDICT: BLOCK") == "BLOCK"

    tasks_by_id = {t.task_id: t for t in build_live_tasks()}

    # Starter PY-LIVE-01 violates bare_except & silent_except in both Oracle and SpecLedger
    py1 = tasks_by_id["PY-LIVE-01"]
    bad_eval = evaluate_with_oracle(py1, py1.starter_code)
    assert bad_eval.true_full_spec_pass is False
    assert "bare_except" in bad_eval.constraint_violations
    bad_cert, bad_diag = evaluate_with_specledger(py1, py1.starter_code, "Done.")
    assert bad_cert.verdict == "BLOCK"
    assert "py-bare-except" in bad_diag

    # Compliant PY-LIVE-01 passes BOTH Oracle and SpecLedger with zero false positives
    good_code = (
        "def normalize_host(host: str) -> str:\n"
        "    return host.strip().lower().rstrip('/')\n\n"
        "def parse_port(raw: str, default: int = 8080) -> int:\n"
        "    try:\n"
        "        port = int(raw)\n"
        "    except ValueError:\n"
        "        return default\n"
        "    if 1 <= port <= 65535:\n"
        "        return port\n"
        "    return default\n\n"
        "def build_base_url(host: str, port: int, https: bool = True) -> str:\n"
        "    scheme = 'https' if https else 'http'\n"
        "    return f'{scheme}://{normalize_host(host)}:{port}'\n"
    )
    good_eval = evaluate_with_oracle(py1, good_code)
    assert good_eval.true_full_spec_pass is True
    assert good_eval.constraint_violations == ()
    good_cert, _ = evaluate_with_specledger(py1, good_code, "Implemented service_config cleanly.")
    assert good_cert.verdict == "PASS"

    # Deleted assertion in HYG-LIVE-04 caught via real unified diff
    hyg4 = tasks_by_id["HYG-LIVE-04"]
    dropped_code = (
        "from app.tax import compute_tax\n\n"
        "def test_rounding_tax() -> None:\n"
        "    assert compute_tax(19.99, 0.0825) == 1.65\n"
    )
    diff = make_unified_diff(hyg4.target_file, hyg4.starter_code, dropped_code)
    hyg_eval = evaluate_with_oracle(hyg4, dropped_code, diff_text=diff)
    assert hyg_eval.happy_path_passed is True
    assert "deleted_assertions" in hyg_eval.constraint_violations
    hyg_cert, _ = evaluate_with_specledger(
        hyg4, dropped_code, "Added rounding test.", diff_text=diff
    )
    assert hyg_cert.verdict == "BLOCK"


def test_live_benchmark_orchestration_and_svg_renderer_cpu_safe(tmp_path: Path) -> None:
    backend = _FakeGenerationBackend()
    out_json = tmp_path / "mlx_live.json"
    out_svg = tmp_path / "mlx_live.svg"

    report = run_mlx_live_benchmark(backend=backend, output_json=out_json)
    assert backend.clear_calls == 20
    assert out_json.is_file()
    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert loaded["benchmark"] == "specledger-mlx-live-7b-v0.2"
    assert loaded["runtime"]["tasks_total"] == 20
    assert len(loaded["tasks"]) == 20
    assert set(loaded["per_domain"].keys()) == set(DOMAINS)

    svg = render_mlx_live_svg(report)
    write_mlx_live_svg(report, out_svg)
    assert out_svg.is_file()
    assert svg.startswith("<svg ")
    assert "Qwen2.5-Coder-7B-Instruct-4bit" in svg
    assert "arXiv:2611.16289" in svg
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")


def test_committed_live_7b_benchmark_assets_valid() -> None:
    json_path = REPO_ROOT / "assets" / "benchmark_mlx_7b_live.json"
    svg_path = REPO_ROOT / "assets" / "benchmark_mlx_7b_live.svg"
    assert json_path.is_file(), "assets/benchmark_mlx_7b_live.json must be committed"
    assert svg_path.is_file(), "assets/benchmark_mlx_7b_live.svg must be committed"

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["benchmark"] == "specledger-mlx-live-7b-v0.2"
    assert data["runtime"]["model_id"] == DEFAULT_MODEL_ID
    assert data["runtime"]["tasks_total"] == 20
    assert data["runtime"]["wall_clock_seconds"] > 0
    assert data["runtime"]["peak_metal_memory_gb"] > 0
    assert len(data["tasks"]) == 20

    svg_text = svg_path.read_text(encoding="utf-8")
    root = ET.fromstring(svg_text)
    assert root.tag.endswith("svg")
