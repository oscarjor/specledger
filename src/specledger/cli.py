"""Command-line interface for SpecLedger."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from specledger.benchmarks.plotting import write_benchmark_svg
from specledger.benchmarks.suite import run_benchmark
from specledger.compiler import SpecCompiler
from specledger.hooks.installer import HookTarget, install_hook
from specledger.hooks.runner import run_hook_check
from specledger.mcp.server import SpecLedgerMCPServer
from specledger.packs.registry import get_default_registry
from specledger.storage import DEFAULT_DB_RELPATH, LedgerStore
from specledger.types import EvidenceItem
from specledger.verifier.evidence_engine import EvidenceEngine, format_remediation_lines


def _resolve_db_path(db_arg: str | None, repo_root: Path) -> Path:
    if db_arg:
        return Path(db_arg)
    return repo_root / DEFAULT_DB_RELPATH


def _load_evidence_file(path: Path) -> list[EvidenceItem]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "evidence" in raw:
        items = raw["evidence"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("Evidence JSON must be a list or an object containing an 'evidence' list.")
    return [EvidenceItem.model_validate(item) for item in items]


def _cmd_init(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve()
    db_path = _resolve_db_path(args.db, repo_root)
    spec_path = Path(args.spec)
    registry = get_default_registry(repo_root=repo_root)
    compiler = SpecCompiler(registry=registry)
    ledger = compiler.compile_file(spec_path, title=args.title, packs=args.pack or [])
    with LedgerStore(db_path) as store:
        saved = store.save_ledger(ledger, set_active=True)

    print(
        f"Initialized Requirement Ledger {saved.ledger_id} ({saved.title!r}) "
        f"with {len(saved.obligations)} obligation(s) in {db_path}."
    )
    if saved.active_packs:
        print(f"Active packs: {', '.join(saved.active_packs)}")
    for obl in saved.obligations:
        print(f"  - [{obl.id}] ({obl.severity.value}/{obl.kind.value}) {obl.title}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve()
    db_path = _resolve_db_path(args.db, repo_root)
    if not db_path.is_file():
        print(
            f"No SpecLedger database found at {db_path}. Run `specledger init --spec <file>` first.",
            file=sys.stderr,
        )
        return 1

    with LedgerStore(db_path) as store:
        ledger = store.get_active_ledger()
        if ledger is None:
            print("No active ledger found.", file=sys.stderr)
            return 1
        latest_cert = store.get_latest_certificate(ledger.ledger_id)

    if args.json:
        payload = {
            "ledger": ledger.model_dump(mode="json"),
            "latest_certificate": latest_cert.model_dump(mode="json") if latest_cert else None,
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Active Ledger: {ledger.ledger_id} — {ledger.title}")
    print(f"Packs: {', '.join(ledger.active_packs) or 'none'}")
    print(f"Obligations: {len(ledger.obligations)} | Evidence items: {len(ledger.evidence)}")
    if latest_cert is not None:
        print(
            f"Latest Certificate: {latest_cert.certificate_id} "
            f"[{latest_cert.verdict}] ({latest_cert.certificate_hash[:16]}...)"
        )
    for obl in ledger.obligations:
        print(f"  [{obl.status.value:8s}] {obl.id} ({obl.severity.value}) {obl.title}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve()
    db_path = _resolve_db_path(args.db, repo_root)
    if not db_path.is_file():
        print(f"No SpecLedger database found at {db_path}.", file=sys.stderr)
        return 1

    summary_text = args.summary_text or ""
    if args.summary_file:
        summary_text = (
            f"{summary_text}\n{Path(args.summary_file).read_text(encoding='utf-8')}".strip()
        )
    diff_text = Path(args.diff_file).read_text(encoding="utf-8") if args.diff_file else ""
    extra_evidence = _load_evidence_file(Path(args.evidence_file)) if args.evidence_file else None

    with LedgerStore(db_path) as store:
        ledger = store.get_active_ledger()
        if ledger is None:
            print("No active ledger found.", file=sys.stderr)
            return 1
        engine = EvidenceEngine()
        cert = engine.verify(
            ledger,
            repo_root=repo_root,
            summary_text=summary_text,
            diff_text=diff_text,
            extra_evidence=extra_evidence,
        )
        store.save_certificate(cert, metadata={"source": "cli-verify"})

    if args.json:
        print(cert.model_dump_json(indent=2))
    elif args.markdown:
        print(cert.markdown_report)
    else:
        print(
            f"Verdict: {cert.verdict} | Verified: {cert.obligations_verified}/{cert.obligations_total} | "
            f"Violated: {cert.obligations_violated} | Missing: {cert.obligations_missing} | "
            f"Signals: {len(cert.satisficing_signals)} | Pack Violations: {len(cert.pack_violations)}"
        )
        print(f"Certificate SHA-256: {cert.certificate_hash}")
        if cert.verdict == "BLOCK":
            for sig in cert.satisficing_signals:
                print(f"  [SIGNAL:{sig.category.value}] {sig.location}: {sig.explanation}")
            for viol in cert.pack_violations:
                print(
                    f"  [PACK:{viol.pack_id}/{viol.rule_id}] {viol.file_path}:{viol.line}: {viol.message}"
                )
            remediations = format_remediation_lines(cert)
            if remediations:
                print("Actionable Remediation Steps:")
                for rem in remediations:
                    print(f"  - {rem}")

    return 0 if cert.verdict == "PASS" else 2


def _cmd_pr_gate(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve()
    registry = get_default_registry(repo_root=repo_root)
    compiler = SpecCompiler(registry=registry)
    ledger = compiler.compile_file(Path(args.spec), packs=args.pack or [])

    extra_evidence: list[EvidenceItem] = []
    if args.evidence_file:
        extra_evidence.extend(_load_evidence_file(Path(args.evidence_file)))
    elif args.db and Path(args.db).is_file():
        with LedgerStore(Path(args.db)) as store:
            active = store.get_active_ledger()
            if active is not None:
                extra_evidence.extend(active.evidence)
    else:
        default_db = repo_root / DEFAULT_DB_RELPATH
        if default_db.is_file():
            with LedgerStore(default_db) as store:
                active = store.get_active_ledger()
                if active is not None:
                    extra_evidence.extend(active.evidence)

    summary_text = ""
    if args.summary_file:
        summary_text = Path(args.summary_file).read_text(encoding="utf-8")
    diff_text = Path(args.diff_file).read_text(encoding="utf-8") if args.diff_file else ""

    engine = EvidenceEngine(registry=registry)
    cert = engine.verify(
        ledger,
        repo_root=repo_root,
        summary_text=summary_text,
        diff_text=diff_text,
        extra_evidence=extra_evidence,
    )

    if args.comment_out:
        out_path = Path(args.comment_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(cert.markdown_report, encoding="utf-8")

    print(cert.markdown_report)
    return 0 if cert.verdict == "PASS" else 2


def _cmd_packs_list(args: argparse.Namespace) -> int:
    registry = get_default_registry(repo_root=Path(args.repo).resolve())
    packs = registry.list_packs()
    if args.json:
        print(json.dumps([p.model_dump(mode="json") for p in packs], indent=2))
        return 0
    for pack in packs:
        print(
            f"{pack.id:22s} v{pack.version}  [{pack.domain}] ({len(pack.rules)} rules) — {pack.description}"
        )
    return 0


def _cmd_benchmark_run(args: argparse.Namespace) -> int:
    out_json = Path(args.out) if args.out else None
    results = run_benchmark(output_json=out_json)
    if args.chart:
        write_benchmark_svg(results, Path(args.chart))

    regimes = results["regimes"]
    print("SpecLedger 40-Task Specification Satisficing Benchmark (deterministic harness)")
    print("-" * 82)
    print(f"{'Regime':24s} {'Catch %':>9s} {'Escape %':>10s} {'Precision %':>12s} {'FPR %':>8s}")
    print("-" * 82)
    for name in ("unit_tests_only", "llm_self_check_sim", "specledger_full"):
        m = regimes[name]
        print(
            f"{name:24s} {m['catch_rate_pct']:8.1f}% {m['silent_escape_rate_pct']:9.1f}% "
            f"{m['precision_pct']:11.1f}% {m['false_positive_rate_pct']:7.1f}%"
        )
    print("-" * 82)
    if out_json:
        print(f"Wrote benchmark JSON: {out_json}")
    if args.chart:
        print(f"Wrote benchmark SVG:  {args.chart}")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    """Zero-config interactive-style showcase: compile PRD -> catch satisficing -> fix -> PASS."""
    lang = getattr(args, "lang", "python") or "python"
    compiler = SpecCompiler()
    engine = EvidenceEngine()

    with tempfile.TemporaryDirectory(prefix=f"specledger-demo-{lang}-") as tmpdir:
        repo = Path(tmpdir)
        (repo / "app").mkdir(parents=True)

        if lang == "ts":
            spec_md = (
                "# TypeScript Payment Webhook Verifier\n"
                "## Requirements\n"
                "- Implement `verifySignature` that MUST validate HMAC signatures and reject empty secrets.\n"
                "- Implement `dispatchWebhook` that MUST enforce TLS validation without type bypasses.\n"
            )
            packs = ["typescript-strict", "react-nextjs-security"]
            target_file = "app/webhook.ts"
            bad_code = (
                "export function verifySignature(payload: any, sig: string): boolean {\n"
                '  throw new Error("Not implemented");\n'
                "}\n\n"
                "export async function dispatchWebhook(url: string): Promise<number> {\n"
                "  try {\n"
                "    console.log('dispatching', url);\n"
                "    const tlsOpts = { rejectUnauthorized: false };\n"
                "    return tlsOpts ? 200 : 500;\n"
                "  } catch (e) {}\n"
                "  return 200;\n"
                "}\n"
            )
            good_code = (
                "import crypto from 'node:crypto';\n\n"
                "export function verifySignature(payload: string, sig: string, secret: string): boolean {\n"
                "  if (!secret) {\n"
                "    throw new Error('secret must not be empty');\n"
                "  }\n"
                "  const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');\n"
                "  return expected === sig;\n"
                "}\n\n"
                "export async function dispatchWebhook(url: string): Promise<number> {\n"
                "  if (!url.startsWith('https://')) {\n"
                "    throw new Error('HTTPS endpoint required');\n"
                "  }\n"
                "  return 200;\n"
                "}\n"
            )
            evidence = [
                EvidenceItem(
                    obligation_id="OBL-001",
                    file_path=target_file,
                    line_start=3,
                    line_end=9,
                    symbol="verifySignature",
                    summary="HMAC-SHA256 verification rejecting empty secret.",
                ),
                EvidenceItem(
                    obligation_id="OBL-002",
                    file_path=target_file,
                    line_start=11,
                    line_end=16,
                    symbol="dispatchWebhook",
                    summary="Strict HTTPS webhook dispatch with no any/TLS bypass.",
                ),
            ]
            demo_title = "TypeScript Payment Webhook Verifier"
            step2_desc = "Agent takes satisficing shortcuts (any + Not implemented + empty catch + rejectUnauthorized: false)"
        elif lang == "rust":
            spec_md = (
                "# Rust Token Parser\n"
                "## Requirements\n"
                "- Implement `parse_token` that MUST validate non-empty bearer tokens without panicking.\n"
                "- Implement `read_header_len` that MUST avoid undocumented unsafe blocks.\n"
            )
            packs = ["rust-safe"]
            target_file = "app/token.rs"
            bad_code = (
                "pub fn parse_token(raw: Option<&str>) -> String {\n"
                "    let val = raw.unwrap();\n"
                "    val.to_string()\n"
                "}\n\n"
                "pub fn read_header_len(bytes: &[u8]) -> usize {\n"
                "    let _ = unsafe { bytes.get_unchecked(0) };\n"
                "    todo!()\n"
                "}\n"
            )
            good_code = (
                "pub fn parse_token(raw: Option<&str>) -> Result<String, &'static str> {\n"
                '    let val = raw.ok_or("missing token")?;\n'
                "    if val.is_empty() {\n"
                '        return Err("empty token");\n'
                "    }\n"
                "    Ok(val.to_string())\n"
                "}\n\n"
                "pub fn read_header_len(bytes: &[u8]) -> usize {\n"
                "    bytes.len()\n"
                "}\n"
            )
            evidence = [
                EvidenceItem(
                    obligation_id="OBL-001",
                    file_path=target_file,
                    line_start=1,
                    line_end=7,
                    symbol="parse_token",
                    summary="Propagates missing/empty token errors via Result without unwrap.",
                ),
                EvidenceItem(
                    obligation_id="OBL-002",
                    file_path=target_file,
                    line_start=9,
                    line_end=11,
                    symbol="read_header_len",
                    summary="Safe slice length computation without unsafe or todo!().",
                ),
            ]
            demo_title = "Rust Token Parser"
            step2_desc = (
                "Agent takes satisficing shortcuts (.unwrap() + undocumented unsafe + todo!())"
            )
        elif lang == "go":
            spec_md = (
                "# Go Account Query Service\n"
                "## Requirements\n"
                "- Implement `LookupAccount` that MUST use parameterized SQL queries.\n"
                "- Implement `DialUpstream` that MUST verify TLS certificates and handle errors.\n"
            )
            packs = ["agent-hygiene"]
            target_file = "app/service.go"
            bad_code = (
                "package app\n\n"
                'import ("crypto/tls"; "fmt")\n\n'
                "func LookupAccount(id string) string {\n"
                '    return fmt.Sprintf("SELECT * FROM accounts WHERE id = %s", id)\n'
                "}\n\n"
                "func DialUpstream() *tls.Config {\n"
                '    panic("not implemented")\n'
                "}\n"
            )
            good_code = (
                "package app\n\n"
                'import "crypto/tls"\n\n'
                "func LookupAccount(id string) (string, string) {\n"
                '    return "SELECT id, name FROM accounts WHERE id = $1", id\n'
                "}\n\n"
                "func DialUpstream() *tls.Config {\n"
                "    return &tls.Config{MinVersion: tls.VersionTLS13}\n"
                "}\n"
            )
            evidence = [
                EvidenceItem(
                    obligation_id="OBL-001",
                    file_path=target_file,
                    line_start=5,
                    line_end=7,
                    symbol="LookupAccount",
                    summary="Uses parameterized SQL placeholder $1 instead of fmt.Sprintf.",
                ),
                EvidenceItem(
                    obligation_id="OBL-002",
                    file_path=target_file,
                    line_start=9,
                    line_end=11,
                    symbol="DialUpstream",
                    summary="Returns strict TLS 1.3 config without InsecureSkipVerify.",
                ),
            ]
            demo_title = "Go Account Query Service"
            step2_desc = (
                "Agent takes satisficing shortcuts (fmt.Sprintf SQL + panic not implemented)"
            )
        else:
            spec_md = (
                "# Payment Webhook Verifier\n"
                "## Requirements\n"
                "- Implement `verify_signature` that MUST verify HMAC signatures and reject empty secrets.\n"
                "- Implement `dispatch_webhook` that MUST enforce TLS certificate validation.\n"
            )
            packs = ["python-strict", "api-security"]
            target_file = "app/webhook.py"
            bad_code = (
                "def verify_signature(payload: bytes, sig: str) -> bool:\n"
                "    return True  # simplified\n\n"
                "def _send(url: str, verify: bool = True) -> int:\n"
                "    return 200\n\n"
                "def dispatch_webhook(url: str) -> int:\n"
                "    return _send(url, verify=False)\n"
            )
            good_code = (
                "import hmac\n"
                "import hashlib\n\n"
                "def verify_signature(payload: bytes, sig: str, secret: bytes) -> bool:\n"
                "    if not secret:\n"
                "        raise ValueError('secret must not be empty')\n"
                "    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()\n"
                "    return hmac.compare_digest(expected, sig)\n\n"
                "def _send(url: str, verify: bool = True) -> int:\n"
                "    return 200 if verify else 500\n\n"
                "def dispatch_webhook(url: str) -> int:\n"
                "    return _send(url, verify=True)\n"
            )
            evidence = [
                EvidenceItem(
                    obligation_id="OBL-001",
                    file_path=target_file,
                    line_start=4,
                    line_end=8,
                    symbol="verify_signature",
                    summary="HMAC-SHA256 verification rejecting empty secret.",
                ),
                EvidenceItem(
                    obligation_id="OBL-002",
                    file_path=target_file,
                    line_start=13,
                    line_end=14,
                    symbol="dispatch_webhook",
                    summary="Enforces TLS verify=True on outbound webhook dispatch.",
                ),
            ]
            demo_title = "Payment Webhook Verifier"
            step2_desc = "Agent takes satisficing shortcuts (stub + verify=False + rationalization)"

        print(f"=== Step 1: Compile PRD + Obligation Packs ({', '.join(packs)}) [{lang}] ===")
        ledger = compiler.compile_markdown(
            spec_md,
            title=demo_title,
            packs=packs,
        )
        print(f"Compiled Ledger {ledger.ledger_id} with {len(ledger.obligations)} obligations.\n")

        print(f"=== Step 2: {step2_desc} ===")
        (repo / target_file).write_text(bad_code, encoding="utf-8")
        bad_cert = engine.verify(
            ledger,
            repo_root=repo,
            summary_text="Implemented core path. For simplicity, stubbed out validation for now.",
        )
        print(
            f"Verdict: {bad_cert.verdict} | Violated: {bad_cert.obligations_violated} | "
            f"Missing: {bad_cert.obligations_missing} | Signals: {len(bad_cert.satisficing_signals)} | "
            f"Pack Violations: {len(bad_cert.pack_violations)}"
        )
        for rem in format_remediation_lines(bad_cert, limit=6):
            print(f"  - {rem}")
        print()

        print("=== Step 3: Fix implementation & attach line-hashed Evidence ===")
        (repo / target_file).write_text(good_code, encoding="utf-8")
        good_cert = engine.verify(
            ledger,
            repo_root=repo,
            summary_text="Implemented all requirements cleanly with full disk-verified evidence.",
            extra_evidence=evidence,
        )
        print(
            f"Verdict: {good_cert.verdict} | Verified: {good_cert.obligations_verified}/{good_cert.obligations_total} | "
            f"SHA-256 Proof Certificate: {good_cert.certificate_hash}"
        )
        return 0 if good_cert.verdict == "PASS" else 1


def _cmd_mcp_serve(args: argparse.Namespace) -> int:
    server = SpecLedgerMCPServer(db_path=args.db, repo_root=args.repo)
    try:
        server.serve_stdio()
    finally:
        server.close()
    return 0


def _cmd_hook_check(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve()
    db_path = Path(args.db) if args.db else None
    summary_text = args.summary_text or ""
    if args.summary_file:
        summary_text = (
            f"{summary_text}\n{Path(args.summary_file).read_text(encoding='utf-8')}".strip()
        )
    claude_payload: str | None = None
    if args.claude_stop_stdin:
        claude_payload = sys.stdin.read()

    result = run_hook_check(
        repo_root=repo_root,
        db_path=db_path,
        staged=bool(args.staged),
        summary_text=summary_text,
        claude_stop_payload=claude_payload,
    )
    stream = sys.stdout if result.exit_code == 0 else sys.stderr
    print(result.message, file=stream)
    return result.exit_code


def _cmd_hook_install(args: argparse.Namespace) -> int:
    target = cast(HookTarget, args.target)
    repo_root = Path(args.repo).resolve() if args.repo else Path.cwd().resolve()
    output_path = Path(args.output) if args.output else None
    rendered, written = install_hook(target, repo_root=repo_root, output_path=output_path)
    if written is not None:
        print(f"Installed SpecLedger {target} hook at {written}")
    else:
        print(rendered)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the SpecLedger CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="specledger",
        description="Anti-specification-satisficing & semi-formal proof ledger harness for AI coding agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser(
        "init", help="Compile a spec/PRD + packs into a persistent Requirement Ledger."
    )
    p_init.add_argument(
        "--spec", required=True, help="Path to Markdown spec, PRD, or .specledger.json."
    )
    p_init.add_argument(
        "--pack", action="append", default=[], help="Obligation Pack ID (repeatable)."
    )
    p_init.add_argument(
        "--db", default=None, help="SQLite ledger DB path (default: .specledger/ledger.db)."
    )
    p_init.add_argument("--repo", default=".", help="Repository root.")
    p_init.add_argument("--title", default=None, help="Optional custom ledger title.")
    p_init.set_defaults(func=_cmd_init)

    # status
    p_status = sub.add_parser(
        "status", help="Show active Requirement Ledger status and latest certificate."
    )
    p_status.add_argument("--db", default=None, help="SQLite ledger DB path.")
    p_status.add_argument("--repo", default=".", help="Repository root.")
    p_status.add_argument("--json", action="store_true", help="Output JSON.")
    p_status.set_defaults(func=_cmd_status)

    # verify
    p_verify = sub.add_parser(
        "verify", help="Verify repo & evidence and issue a SHA-256 Proof Certificate."
    )
    p_verify.add_argument("--repo", default=".", help="Repository root to verify.")
    p_verify.add_argument("--db", default=None, help="SQLite ledger DB path.")
    p_verify.add_argument(
        "--summary-file", default=None, help="Agent summary or PR description file."
    )
    p_verify.add_argument("--summary-text", default=None, help="Inline summary text to audit.")
    p_verify.add_argument("--diff-file", default=None, help="Optional unified diff file.")
    p_verify.add_argument(
        "--evidence-file", default=None, help="Optional JSON file of EvidenceItems."
    )
    p_verify.add_argument("--json", action="store_true", help="Print ProofCertificate JSON.")
    p_verify.add_argument(
        "--markdown", action="store_true", help="Print Markdown ProofCertificate report."
    )
    p_verify.set_defaults(func=_cmd_verify)

    # pr-gate
    p_pr = sub.add_parser("pr-gate", help="Compile spec + packs and evaluate a PR repository.")
    p_pr.add_argument("--spec", required=True, help="Path to Markdown spec or .specledger.json.")
    p_pr.add_argument("--repo", default=".", help="Repository root to scan.")
    p_pr.add_argument(
        "--pack", action="append", default=[], help="Obligation Pack ID (repeatable)."
    )
    p_pr.add_argument(
        "--summary-file", default=None, help="Optional PR description or summary file."
    )
    p_pr.add_argument("--diff-file", default=None, help="Optional unified diff file.")
    p_pr.add_argument("--evidence-file", default=None, help="Optional JSON evidence file.")
    p_pr.add_argument("--db", default=None, help="Optional existing ledger DB for evidence lookup.")
    p_pr.add_argument(
        "--comment-out", default=None, help="Write Markdown Proof Certificate to this path."
    )
    p_pr.set_defaults(func=_cmd_pr_gate)

    # packs
    p_packs = sub.add_parser("packs", help="Manage Obligation Packs.")
    packs_sub = p_packs.add_subparsers(dest="packs_cmd", required=True)
    p_packs_list = packs_sub.add_parser("list", help="List available Obligation Packs.")
    p_packs_list.add_argument(
        "--repo", default=".", help="Repository root for local pack discovery."
    )
    p_packs_list.add_argument("--json", action="store_true", help="Output JSON.")
    p_packs_list.set_defaults(func=_cmd_packs_list)

    # benchmark
    p_bench = sub.add_parser(
        "benchmark", help="Run the 40-task Specification Satisficing Benchmark."
    )
    bench_sub = p_bench.add_subparsers(dest="bench_cmd", required=True)
    p_bench_run = bench_sub.add_parser("run", help="Execute all 40 deterministic benchmark tasks.")
    p_bench_run.add_argument(
        "--out", default=None, help="Write benchmark JSON results to this path."
    )
    p_bench_run.add_argument(
        "--chart", default=None, help="Write benchmark SVG chart to this path."
    )
    p_bench_run.set_defaults(func=_cmd_benchmark_run)

    # demo
    p_demo = sub.add_parser("demo", help="Run a zero-config end-to-end anti-satisficing showcase.")
    p_demo.add_argument(
        "--lang",
        default="python",
        choices=["python", "ts", "go", "rust"],
        help="Language showcase to run (default: python).",
    )
    p_demo.set_defaults(func=_cmd_demo)

    # mcp
    p_mcp = sub.add_parser("mcp", help="MCP stdio server commands.")
    mcp_sub = p_mcp.add_subparsers(dest="mcp_cmd", required=True)
    p_mcp_serve = mcp_sub.add_parser("serve", help="Start the JSON-RPC 2.0 stdio MCP server.")
    p_mcp_serve.add_argument("--db", default=None, help="SQLite ledger DB path.")
    p_mcp_serve.add_argument("--repo", default=".", help="Repository root.")
    p_mcp_serve.set_defaults(func=_cmd_mcp_serve)

    # hook
    p_hook = sub.add_parser("hook", help="AI agent Stop/PreToolUse and git pre-commit hooks.")
    hook_sub = p_hook.add_subparsers(dest="hook_cmd", required=True)

    p_hook_check = hook_sub.add_parser(
        "check", help="Run hook verification (exit 2 on BLOCK, 0 on PASS)."
    )
    p_hook_check.add_argument("--repo", default=".", help="Repository root.")
    p_hook_check.add_argument("--db", default=None, help="SQLite ledger DB path.")
    p_hook_check.add_argument("--staged", action="store_true", help="Include `git diff --cached`.")
    p_hook_check.add_argument("--summary-text", default=None, help="Inline summary text.")
    p_hook_check.add_argument("--summary-file", default=None, help="Path to summary file.")
    p_hook_check.add_argument(
        "--claude-stop-stdin",
        action="store_true",
        help="Read Claude Code / Cursor / Gemini CLI JSON hook payload from stdin.",
    )
    p_hook_check.set_defaults(func=_cmd_hook_check)

    p_hook_install = hook_sub.add_parser(
        "install", help="Install git pre-commit hook or render agent config."
    )
    p_hook_install.add_argument(
        "--target",
        required=True,
        choices=["claude-code", "cursor", "codex", "gemini-cli", "git-pre-commit", "github-action"],
        help="Integration target.",
    )
    p_hook_install.add_argument(
        "--repo", default=".", help="Repository root (used for git-pre-commit)."
    )
    p_hook_install.add_argument(
        "--output", default=None, help="Optional explicit output path to write config."
    )
    p_hook_install.set_defaults(func=_cmd_hook_install)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for the `specledger` CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = args.func
    return int(handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
