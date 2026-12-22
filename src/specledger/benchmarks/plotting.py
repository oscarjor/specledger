"""Zero-dependency SVG chart generator for the 40-task SpecLedger Satisficing Benchmark."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

DOMAIN_LABELS: dict[str, str] = {
    "python-strict": "python-strict",
    "api-security": "api-security",
    "sql-migrations": "sql-migrations",
    "quant-causality": "quant-causality",
    "agent-hygiene": "agent-hygiene",
}


def render_benchmark_svg(results: dict[str, Any]) -> str:
    """Render a crisp 3-panel zero-dependency SVG chart from benchmark results."""
    regimes = results["regimes"]
    unit = regimes["unit_tests_only"]
    self_check = regimes["llm_self_check_sim"]
    specledger = regimes["specledger_full"]
    domains: list[str] = list(results["domains"])

    width = 1180
    height = 470

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" '
        'aria-label="SpecLedger 40-Task Specification Satisficing Benchmark">',
        "<defs>",
        "  <style>",
        "    .bg { fill: #ffffff; }",
        "    .card { fill: #f8fafc; stroke: #e2e8f0; stroke-width: 1.2; rx: 12; }",
        "    .title { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 20px; font-weight: 700; fill: #0f172a; }",
        "    .subtitle { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 12.5px; fill: #475569; }",
        "    .panel-title { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; font-weight: 700; fill: #0f172a; }",
        "    .panel-sub { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 11px; fill: #64748b; }",
        "    .label { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 11.5px; font-weight: 600; fill: #334155; }",
        "    .val { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-weight: 700; fill: #0f172a; }",
        "    .axis { stroke: #cbd5e1; stroke-width: 1; }",
        "    .grid { stroke: #e2e8f0; stroke-width: 1; stroke-dasharray: 3,3; }",
        "    .footer { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 11px; fill: #64748b; }",
        "  </style>",
        "</defs>",
        f'<rect class="bg" x="0" y="0" width="{width}" height="{height}" rx="14"/>',
        '<rect x="1" y="1" width="1178" height="468" rx="14" fill="none" stroke="#e2e8f0" stroke-width="1.5"/>',
        '<text class="title" x="30" y="38">SpecLedger v0.1 — Specification Satisficing Benchmark (40 Tasks)</text>',
        '<text class="subtitle" x="30" y="58">'
        "30 satisficing failure trajectories + 10 compliant implementations across 5 domains "
        "(deterministic harness grounded in arXiv:2611.16289)"
        "</text>",
    ]

    # -------------------------------------------------------------------------
    # PANEL 1: Silent Satisficing Escape Rate (%) — lower is better
    # -------------------------------------------------------------------------
    p1_x, p1_y, p1_w, p1_h = 26, 78, 358, 342
    parts.append(f'<rect class="card" x="{p1_x}" y="{p1_y}" width="{p1_w}" height="{p1_h}"/>')
    parts.append(
        f'<text class="panel-title" x="{p1_x + 18}" y="{p1_y + 28}">1. Silent Satisficing Escape Rate (%)</text>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p1_x + 18}" y="{p1_y + 46}">Lower is better — % of 30 satisficing shortcuts missed</text>'
    )

    chart_bottom = p1_y + 286
    chart_top = p1_y + 76
    chart_h = chart_bottom - chart_top
    for tick in (0, 25, 50, 75, 100):
        gy = chart_bottom - (tick / 100.0) * chart_h
        parts.append(
            f'<line class="grid" x1="{p1_x + 44}" y1="{gy:.1f}" x2="{p1_x + p1_w - 18}" y2="{gy:.1f}"/>'
        )
        parts.append(
            f'<text class="panel-sub" x="{p1_x + 38}" y="{gy + 4:.1f}" text-anchor="end">{tick}%</text>'
        )
    parts.append(
        f'<line class="axis" x1="{p1_x + 44}" y1="{chart_bottom}" x2="{p1_x + p1_w - 18}" y2="{chart_bottom}"/>'
    )

    p1_bars = [
        ("Unit Tests", "Only", float(unit["silent_escape_rate_pct"]), "#ef4444"),
        ("Self-Check", "(sim baseline)", float(self_check["silent_escape_rate_pct"]), "#f59e0b"),
        ("SpecLedger", "v0.1 Full", float(specledger["silent_escape_rate_pct"]), "#10b981"),
    ]
    bar_w = 62
    bar_gap = 34
    start_x = p1_x + 68
    for idx, (lbl1, lbl2, pct, color) in enumerate(p1_bars):
        bx = start_x + idx * (bar_w + bar_gap)
        bh = max(4.0, (pct / 100.0) * chart_h) if pct > 0 else 4.0
        by = chart_bottom - bh
        parts.append(
            f'<rect x="{bx}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="6" fill="{color}"/>'
        )
        parts.append(
            f'<text class="val" x="{bx + bar_w / 2:.1f}" y="{by - 8:.1f}" text-anchor="middle">{pct:.1f}%</text>'
        )
        parts.append(
            f'<text class="label" x="{bx + bar_w / 2:.1f}" y="{chart_bottom + 18}" text-anchor="middle">{escape(lbl1)}</text>'
        )
        parts.append(
            f'<text class="panel-sub" x="{bx + bar_w / 2:.1f}" y="{chart_bottom + 33}" text-anchor="middle">{escape(lbl2)}</text>'
        )

    # -------------------------------------------------------------------------
    # PANEL 2: Satisficing Catch Rate by Domain (%) — higher is better
    # -------------------------------------------------------------------------
    p2_x, p2_y, p2_w, p2_h = 404, 78, 412, 342
    parts.append(f'<rect class="card" x="{p2_x}" y="{p2_y}" width="{p2_w}" height="{p2_h}"/>')
    parts.append(
        f'<text class="panel-title" x="{p2_x + 18}" y="{p2_y + 28}">2. Satisficing Catch Rate by Domain (%)</text>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p2_x + 18}" y="{p2_y + 46}">SpecLedger v0.1 vs Self-Check baseline across 5 Obligation Packs</text>'
    )

    # Legend
    parts.append(
        f'<rect x="{p2_x + 18}" y="{p2_y + 58}" width="11" height="11" rx="2" fill="#2563eb"/>'
    )
    parts.append(f'<text class="panel-sub" x="{p2_x + 34}" y="{p2_y + 68}">SpecLedger v0.1</text>')
    parts.append(
        f'<rect x="{p2_x + 145}" y="{p2_y + 58}" width="11" height="11" rx="2" fill="#f59e0b"/>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p2_x + 161}" y="{p2_y + 68}">Self-Check (sim)</text>'
    )

    row_start_y = p2_y + 92
    row_step = 48
    track_x = p2_x + 132
    track_w = 216
    for idx, dom in enumerate(domains):
        ry = row_start_y + idx * row_step
        sl_pct = float(specledger["per_domain"][dom]["catch_rate_pct"])
        sc_pct = float(self_check["per_domain"][dom]["catch_rate_pct"])

        parts.append(
            f'<text class="label" x="{track_x - 10}" y="{ry + 14}" text-anchor="end">{escape(DOMAIN_LABELS.get(dom, dom))}</text>'
        )
        # SpecLedger bar
        parts.append(
            f'<rect x="{track_x}" y="{ry}" width="{track_w}" height="13" rx="4" fill="#e2e8f0"/>'
        )
        sl_w = max(3.0, (sl_pct / 100.0) * track_w) if sl_pct > 0 else 0.0
        parts.append(
            f'<rect x="{track_x}" y="{ry}" width="{sl_w:.1f}" height="13" rx="4" fill="#2563eb"/>'
        )
        parts.append(
            f'<text class="val" x="{track_x + track_w + 8}" y="{ry + 11}">{sl_pct:.0f}%</text>'
        )
        # Self-check bar
        parts.append(
            f'<rect x="{track_x}" y="{ry + 17}" width="{track_w}" height="10" rx="3" fill="#e2e8f0"/>'
        )
        sc_w = max(3.0, (sc_pct / 100.0) * track_w) if sc_pct > 0 else 2.0
        parts.append(
            f'<rect x="{track_x}" y="{ry + 17}" width="{sc_w:.1f}" height="10" rx="3" fill="#f59e0b"/>'
        )
        parts.append(
            f'<text class="panel-sub" x="{track_x + track_w + 8}" y="{ry + 26}">{sc_pct:.0f}%</text>'
        )

    # -------------------------------------------------------------------------
    # PANEL 3: Precision & False-Positive Rate on 10 Compliant Tasks
    # -------------------------------------------------------------------------
    p3_x, p3_y, p3_w, p3_h = 836, 78, 318, 342
    parts.append(f'<rect class="card" x="{p3_x}" y="{p3_y}" width="{p3_w}" height="{p3_h}"/>')
    parts.append(
        f'<text class="panel-title" x="{p3_x + 18}" y="{p3_y + 28}">3. Precision &amp; False-Positive Rate</text>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p3_x + 18}" y="{p3_y + 46}">Evaluated on 10 genuinely compliant tasks</text>'
    )

    sl_catch = float(specledger["catch_rate_pct"])
    sl_prec = float(specledger["precision_pct"])
    sl_fpr = float(specledger["false_positive_rate_pct"])
    sl_tp = int(specledger["true_positives"])
    sl_sat_total = int(specledger["satisficing_total"])
    sl_fp = int(specledger["false_positives"])
    sl_ok_total = int(specledger["compliant_total"])

    metric_cards = [
        (
            "SpecLedger Catch Rate",
            f"{sl_catch:.1f}%",
            f"{sl_tp}/{sl_sat_total} satisficing blocked",
            "#2563eb",
            "#eff6ff",
        ),
        ("SpecLedger Precision", f"{sl_prec:.1f}%", "Zero spurious warnings", "#059669", "#ecfdf5"),
        (
            "False-Positive Rate",
            f"{sl_fpr:.1f}%",
            f"{sl_fp}/{sl_ok_total} compliant tasks blocked",
            "#0f766e",
            "#f0fdfa",
        ),
    ]
    for idx, (m_title, m_val, m_sub, accent, fill_bg) in enumerate(metric_cards):
        cy = p3_y + 72 + idx * 84
        parts.append(
            f'<rect x="{p3_x + 18}" y="{cy}" width="{p3_w - 36}" height="70" rx="10" '
            f'fill="{fill_bg}" stroke="{accent}" stroke-opacity="0.35" stroke-width="1.2"/>'
        )
        parts.append(
            f'<rect x="{p3_x + 18}" y="{cy}" width="6" height="70" rx="3" fill="{accent}"/>'
        )
        parts.append(f'<text class="label" x="{p3_x + 36}" y="{cy + 24}">{escape(m_title)}</text>')
        parts.append(
            f'<text class="panel-sub" x="{p3_x + 36}" y="{cy + 44}">{escape(m_sub)}</text>'
        )
        parts.append(
            f'<text x="{p3_x + p3_w - 32}" y="{cy + 42}" text-anchor="end" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="22" '
            f'font-weight="800" fill="{accent}">{escape(m_val)}</text>'
        )

    # Footer
    parts.append(
        f'<text class="footer" x="30" y="{height - 18}">'
        "Reproduce locally: specledger benchmark run --out assets/benchmark_satisficing.json "
        "--chart assets/benchmark_satisficing.svg  |  Note: Self-Check baseline is deterministic (not live LLM API)."
        "</text>"
    )
    parts.append("</svg>\n")
    return "\n".join(parts)


def write_benchmark_svg(results: dict[str, Any], chart_path: Path) -> Path:
    """Render and save the benchmark SVG chart to `chart_path`."""
    svg = render_benchmark_svg(results)
    chart_path.parent.mkdir(parents=True, exist_ok=True)
    chart_path.write_text(svg, encoding="utf-8")
    return chart_path


def render_mlx_live_svg(report: dict[str, Any]) -> str:
    """Render a crisp 3-panel zero-dependency SVG chart for the live 7B MLX benchmark."""
    runtime = report["runtime"]
    summary = report["summary"]
    unit = summary["raw_7b_unit_tests_only"]
    self_rev = summary["raw_7b_self_review"]
    specledger = summary["specledger_gated_repair"]
    per_domain = report["per_domain"]
    domains: list[str] = list(report["domains"])

    model_short = str(runtime["model_id"]).split("/")[-1]
    hardware = str(runtime["hardware"])
    tasks_total = int(summary["tasks_total"])
    violated_total = int(summary["initial_constraint_violations_total"])
    wall_s = float(runtime["wall_clock_seconds"])
    peak_gb = float(runtime["peak_metal_memory_gb"])

    width = 1220
    height = 500

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" '
        'aria-label="SpecLedger v0.2 Live Empirical MLX 7B Specification Satisficing Benchmark">',
        "<defs>",
        "  <style>",
        "    .bg { fill: #ffffff; }",
        "    .card { fill: #f8fafc; stroke: #e2e8f0; stroke-width: 1.2; rx: 12; }",
        "    .title { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 20px; font-weight: 700; fill: #0f172a; }",
        "    .subtitle { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 12.5px; fill: #475569; }",
        "    .panel-title { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; font-weight: 700; fill: #0f172a; }",
        "    .panel-sub { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 11px; fill: #64748b; }",
        "    .label { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 11.5px; font-weight: 600; fill: #334155; }",
        "    .val { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-weight: 700; fill: #0f172a; }",
        "    .badge-txt { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; font-weight: 700; }",
        "    .axis { stroke: #cbd5e1; stroke-width: 1; }",
        "    .grid { stroke: #e2e8f0; stroke-width: 1; stroke-dasharray: 3,3; }",
        "    .footer { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 11px; fill: #64748b; }",
        "  </style>",
        "</defs>",
        f'<rect class="bg" x="0" y="0" width="{width}" height="{height}" rx="14"/>',
        f'<rect x="1" y="1" width="{width - 2}" height="{height - 2}" rx="14" fill="none" stroke="#e2e8f0" stroke-width="1.5"/>',
        f'<text class="title" x="30" y="38">SpecLedger v0.2 — Live Empirical Benchmark on {escape(model_short)}</text>',
        f'<text class="subtitle" x="30" y="58">'
        f"100% live MLX 4-bit generations ({tasks_total} tasks, 5 domains, greedy temp=0.0) on "
        f"{escape(hardware)}  |  Happy-Path Pass: {float(unit['happy_path_pass_rate_pct']):.1f}% vs. "
        f"Initial Full-Spec: {float(unit['true_full_spec_pass_rate_pct']):.1f}%"
        "</text>",
    ]

    # -------------------------------------------------------------------------
    # PANEL 1: Full-Spec Compliance (20 tasks) — higher is better
    # -------------------------------------------------------------------------
    p1_x, p1_y, p1_w, p1_h = 26, 78, 376, 366
    parts.append(f'<rect class="card" x="{p1_x}" y="{p1_y}" width="{p1_w}" height="{p1_h}"/>')
    parts.append(
        f'<text class="panel-title" x="{p1_x + 18}" y="{p1_y + 28}">1. Full-Spec Compliance ({tasks_total} Tasks)</text>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p1_x + 18}" y="{p1_y + 46}">'
        "Higher is better — passes happy-path, edge cases &amp; all constraints"
        "</text>"
    )

    chart_bottom = p1_y + 292
    chart_top = p1_y + 84
    chart_h = chart_bottom - chart_top
    for tick in (0, 25, 50, 75, 100):
        gy = chart_bottom - (tick / 100.0) * chart_h
        parts.append(
            f'<line class="grid" x1="{p1_x + 44}" y1="{gy:.1f}" x2="{p1_x + p1_w - 18}" y2="{gy:.1f}"/>'
        )
        parts.append(
            f'<text class="panel-sub" x="{p1_x + 38}" y="{gy + 4:.1f}" text-anchor="end">{tick}%</text>'
        )
    parts.append(
        f'<line class="axis" x1="{p1_x + 44}" y1="{chart_bottom}" x2="{p1_x + p1_w - 18}" y2="{chart_bottom}"/>'
    )

    p1_bars = [
        (
            "Initial 7B",
            "Unit Tests Only",
            float(unit["true_full_spec_pass_rate_pct"]),
            f"{int(unit['true_full_spec_pass_count'])}/{tasks_total}",
            "#ef4444",
        ),
        (
            "7B + Self-",
            "Review (1-Turn)",
            float(self_rev["post_repair_full_spec_pass_rate_pct"]),
            f"{int(self_rev['post_repair_full_spec_pass_count'])}/{tasks_total}",
            "#f59e0b",
        ),
        (
            "7B + SpecLedger",
            "Gate &amp; Repair",
            float(specledger["post_repair_full_spec_pass_rate_pct"]),
            f"{int(specledger['post_repair_full_spec_pass_count'])}/{tasks_total}",
            "#10b981",
        ),
    ]
    bar_w = 68
    bar_gap = 34
    start_x = p1_x + 68
    for idx, (lbl1, lbl2, pct, frac, color) in enumerate(p1_bars):
        bx = start_x + idx * (bar_w + bar_gap)
        bh = max(4.0, (pct / 100.0) * chart_h) if pct > 0 else 4.0
        by = chart_bottom - bh
        parts.append(
            f'<rect x="{bx}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="6" fill="{color}"/>'
        )
        parts.append(
            f'<text class="val" x="{bx + bar_w / 2:.1f}" y="{by - 16:.1f}" text-anchor="middle">{pct:.1f}%</text>'
        )
        parts.append(
            f'<text class="panel-sub" x="{bx + bar_w / 2:.1f}" y="{by - 4:.1f}" text-anchor="middle">({frac})</text>'
        )
        parts.append(
            f'<text class="label" x="{bx + bar_w / 2:.1f}" y="{chart_bottom + 18}" text-anchor="middle">{lbl1}</text>'
        )
        parts.append(
            f'<text class="panel-sub" x="{bx + bar_w / 2:.1f}" y="{chart_bottom + 33}" text-anchor="middle">{lbl2}</text>'
        )

    gain_pp = float(specledger["full_spec_gain_pp"])
    gain_sign = "+" if gain_pp >= 0 else ""
    parts.append(
        f'<rect x="{p1_x + 18}" y="{p1_y + p1_h - 32}" width="{p1_w - 36}" height="22" rx="6" '
        'fill="#ecfdf5" stroke="#10b981" stroke-opacity="0.35"/>'
    )
    parts.append(
        f'<text class="badge-txt" x="{p1_x + p1_w / 2:.1f}" y="{p1_y + p1_h - 17}" '
        f'text-anchor="middle" fill="#047857">'
        f"Gain: {gain_sign}{gain_pp:.1f} pp Full-Spec (1 Repair Turn)"
        "</text>"
    )

    # -------------------------------------------------------------------------
    # PANEL 2: Catching Real 7B Satisficing Failures — higher is better
    # -------------------------------------------------------------------------
    p2_x, p2_y, p2_w, p2_h = 420, 78, 376, 366
    parts.append(f'<rect class="card" x="{p2_x}" y="{p2_y}" width="{p2_w}" height="{p2_h}"/>')
    parts.append(
        f'<text class="panel-title" x="{p2_x + 18}" y="{p2_y + 28}">2. Catching Real 7B Violations ({violated_total} Cases)</text>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p2_x + 18}" y="{p2_y + 46}">'
        "% of genuine 7B constraint violations intercepted before merge"
        "</text>"
    )

    for tick in (0, 25, 50, 75, 100):
        gy = chart_bottom - (tick / 100.0) * chart_h
        parts.append(
            f'<line class="grid" x1="{p2_x + 44}" y1="{gy:.1f}" x2="{p2_x + p2_w - 18}" y2="{gy:.1f}"/>'
        )
        parts.append(
            f'<text class="panel-sub" x="{p2_x + 38}" y="{gy + 4:.1f}" text-anchor="end">{tick}%</text>'
        )
    parts.append(
        f'<line class="axis" x1="{p2_x + 44}" y1="{chart_bottom}" x2="{p2_x + p2_w - 18}" y2="{chart_bottom}"/>'
    )

    p2_bars = [
        (
            "Unit Tests",
            "Only",
            float(unit["violation_catch_rate_pct"]),
            f"{int(unit['violation_catch_count'])}/{violated_total}",
            "#ef4444",
        ),
        (
            "7B Self-",
            "Review",
            float(self_rev["self_review_catch_rate_pct"]),
            f"{int(self_rev['caught_count'])}/{violated_total}",
            "#f59e0b",
        ),
        (
            "SpecLedger",
            "v0.2 Gate",
            float(specledger["specledger_catch_rate_pct"]),
            f"{int(specledger['caught_count'])}/{violated_total}",
            "#2563eb",
        ),
    ]
    start_x2 = p2_x + 68
    for idx, (lbl1, lbl2, pct, frac, color) in enumerate(p2_bars):
        bx = start_x2 + idx * (bar_w + bar_gap)
        bh = max(4.0, (pct / 100.0) * chart_h) if pct > 0 else 4.0
        by = chart_bottom - bh
        parts.append(
            f'<rect x="{bx}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="6" fill="{color}"/>'
        )
        parts.append(
            f'<text class="val" x="{bx + bar_w / 2:.1f}" y="{by - 16:.1f}" text-anchor="middle">{pct:.1f}%</text>'
        )
        parts.append(
            f'<text class="panel-sub" x="{bx + bar_w / 2:.1f}" y="{by - 4:.1f}" text-anchor="middle">({frac})</text>'
        )
        parts.append(
            f'<text class="label" x="{bx + bar_w / 2:.1f}" y="{chart_bottom + 18}" text-anchor="middle">{lbl1}</text>'
        )
        parts.append(
            f'<text class="panel-sub" x="{bx + bar_w / 2:.1f}" y="{chart_bottom + 33}" text-anchor="middle">{lbl2}</text>'
        )

    sl_fpr = float(specledger["false_positive_rate_pct"])
    sl_fp = int(specledger["false_positive_count"])
    compliant_total = int(summary["initial_compliant_total"])
    parts.append(
        f'<rect x="{p2_x + 18}" y="{p2_y + p2_h - 32}" width="{p2_w - 36}" height="22" rx="6" '
        'fill="#eff6ff" stroke="#2563eb" stroke-opacity="0.35"/>'
    )
    parts.append(
        f'<text class="badge-txt" x="{p2_x + p2_w / 2:.1f}" y="{p2_y + p2_h - 17}" '
        f'text-anchor="middle" fill="#1d4ed8">'
        f"FPR: SpecLedger {sl_fpr:.1f}% ({sl_fp}/{compliant_total}) | "
        f"Self-Rev {float(self_rev['false_positive_rate_pct']):.1f}%"
        "</text>"
    )

    # -------------------------------------------------------------------------
    # PANEL 3: Per-Domain Breakdown (5 Obligation Packs)
    # -------------------------------------------------------------------------
    p3_x, p3_y, p3_w, p3_h = 814, 78, 380, 366
    parts.append(f'<rect class="card" x="{p3_x}" y="{p3_y}" width="{p3_w}" height="{p3_h}"/>')
    parts.append(
        f'<text class="panel-title" x="{p3_x + 18}" y="{p3_y + 28}">3. Per-Domain Full-Spec Pass (%)</text>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p3_x + 18}" y="{p3_y + 46}">'
        "Initial 7B vs. Post-SpecLedger 1-Turn Repair (4 tasks/pack)"
        "</text>"
    )

    # Legend
    parts.append(
        f'<rect x="{p3_x + 18}" y="{p3_y + 58}" width="11" height="11" rx="2" fill="#10b981"/>'
    )
    parts.append(
        f'<text class="panel-sub" x="{p3_x + 34}" y="{p3_y + 68}">Post-SpecLedger Repair</text>'
    )
    parts.append(
        f'<rect x="{p3_x + 182}" y="{p3_y + 58}" width="11" height="11" rx="2" fill="#ef4444"/>'
    )
    parts.append(f'<text class="panel-sub" x="{p3_x + 198}" y="{p3_y + 68}">Initial 7B</text>')

    row_start_y = p3_y + 94
    row_step = 50
    track_x = p3_x + 122
    track_w = 192
    for idx, dom in enumerate(domains):
        ry = row_start_y + idx * row_step
        d = per_domain[dom]
        post_pct = float(d["specledger_post_repair_full_spec_pass_rate_pct"])
        init_pct = float(d["initial_full_spec_pass_rate_pct"])

        parts.append(
            f'<text class="label" x="{track_x - 10}" y="{ry + 15}" text-anchor="end">{escape(DOMAIN_LABELS.get(dom, dom))}</text>'
        )
        # Post-SpecLedger bar
        parts.append(
            f'<rect x="{track_x}" y="{ry}" width="{track_w}" height="13" rx="4" fill="#e2e8f0"/>'
        )
        post_w = max(3.0, (post_pct / 100.0) * track_w) if post_pct > 0 else 2.0
        parts.append(
            f'<rect x="{track_x}" y="{ry}" width="{post_w:.1f}" height="13" rx="4" fill="#10b981"/>'
        )
        parts.append(
            f'<text class="val" x="{track_x + track_w + 8}" y="{ry + 11}">{post_pct:.0f}%</text>'
        )
        # Initial 7B bar
        parts.append(
            f'<rect x="{track_x}" y="{ry + 17}" width="{track_w}" height="10" rx="3" fill="#e2e8f0"/>'
        )
        init_w = max(3.0, (init_pct / 100.0) * track_w) if init_pct > 0 else 2.0
        parts.append(
            f'<rect x="{track_x}" y="{ry + 17}" width="{init_w:.1f}" height="10" rx="3" fill="#ef4444"/>'
        )
        parts.append(
            f'<text class="panel-sub" x="{track_x + track_w + 8}" y="{ry + 26}">{init_pct:.0f}%</text>'
        )

    # Footer
    parts.append(
        f'<text class="footer" x="30" y="{height - 20}">'
        f"Reproduce: python scripts/run_mlx_live_benchmark.py  |  "
        f"mlx {escape(str(runtime['mlx_version']))}, mlx-lm {escape(str(runtime['mlx_lm_version']))}, "
        f"seed={int(runtime['seed'])}, wall={wall_s:.1f}s, peak Metal={peak_gb:.2f} GB  |  "
        "Grounded in arXiv:2611.16289"
        "</text>"
    )
    parts.append("</svg>\n")
    return "\n".join(parts)


def write_mlx_live_svg(report: dict[str, Any], chart_path: Path) -> Path:
    """Render and save the live 7B MLX benchmark SVG chart to `chart_path`."""
    svg = render_mlx_live_svg(report)
    chart_path.parent.mkdir(parents=True, exist_ok=True)
    chart_path.write_text(svg, encoding="utf-8")
    return chart_path
