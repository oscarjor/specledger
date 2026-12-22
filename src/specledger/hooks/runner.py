"""Hook execution runner for Claude Code, Cursor, Gemini CLI, and git pre-commit."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from specledger.compiler import SpecCompiler
from specledger.storage import DEFAULT_DB_RELPATH, LedgerStore
from specledger.types import ProofCertificate
from specledger.verifier.evidence_engine import EvidenceEngine


@dataclass(frozen=True)
class HookCheckResult:
    """Result of executing `specledger hook check`."""

    exit_code: int
    verdict: str
    message: str
    certificate: ProofCertificate | None = None


def extract_summary_from_hook_payload(raw_stdin: str) -> tuple[str, str]:
    """Extract assistant summary text and optional diff/tool content from a JSON hook payload."""
    stripped = raw_stdin.strip()
    if not stripped:
        return "", ""
    try:
        payload: Any = json.loads(stripped)
    except json.JSONDecodeError:
        return stripped, ""
    if not isinstance(payload, dict):
        return stripped, ""

    summary_parts: list[str] = []
    for key in (
        "last_assistant_message",
        "assistant_message",
        "response",
        "summary",
        "message",
        "stop_hook_message",
        "transcript_summary",
    ):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            summary_parts.append(val.strip())

    # If transcript_path is supplied and readable, grab the last assistant entry.
    transcript_path = payload.get("transcript_path")
    if isinstance(transcript_path, str) and transcript_path.strip() and not summary_parts:
        tp = Path(transcript_path)
        if tp.is_file():
            try:
                lines = [ln for ln in tp.read_text(encoding="utf-8").splitlines() if ln.strip()]
                for raw in reversed(lines[-20:]):
                    try:
                        entry = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(entry, dict) and entry.get("role") == "assistant":
                        content = entry.get("content", "")
                        if isinstance(content, str) and content.strip():
                            summary_parts.append(content.strip())
                            break
            except OSError:
                pass

    diff_parts: list[str] = []
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        for key in ("diff", "patch"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                diff_parts.append(val)
        for key in ("content", "new_string", "new_str"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                diff_parts.append("\n".join(f"+{ln}" for ln in val.splitlines()))

    return "\n".join(summary_parts), "\n".join(diff_parts)


def get_staged_git_diff(repo_root: Path) -> str:
    """Return `git diff --cached` output for a repository, or empty string if unavailable."""
    proc = subprocess.run(
        ["git", "diff", "--cached"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout


def run_hook_check(
    *,
    repo_root: Path,
    db_path: Path | None = None,
    staged: bool = False,
    summary_text: str = "",
    claude_stop_payload: str | None = None,
) -> HookCheckResult:
    """Execute SpecLedger verification for agent stop/tool hooks or git pre-commit."""
    resolved_repo = repo_root.resolve()
    resolved_db = db_path if db_path is not None else (resolved_repo / DEFAULT_DB_RELPATH)

    combined_summary = summary_text
    diff_text = ""

    if claude_stop_payload is not None:
        hook_summary, hook_diff = extract_summary_from_hook_payload(claude_stop_payload)
        if hook_summary:
            combined_summary = f"{combined_summary}\n{hook_summary}".strip()
        if hook_diff:
            diff_text = hook_diff

    if staged:
        staged_diff = get_staged_git_diff(resolved_repo)
        if staged_diff:
            diff_text = f"{diff_text}\n{staged_diff}".strip()

    engine = EvidenceEngine()

    if resolved_db.is_file():
        with LedgerStore(resolved_db) as store:
            ledger = store.get_active_ledger()
            if ledger is not None:
                cert = engine.verify(
                    ledger,
                    repo_root=resolved_repo,
                    summary_text=combined_summary,
                    diff_text=diff_text,
                )
                store.save_certificate(cert, metadata={"source": "hook"})
                if cert.verdict == "PASS":
                    return HookCheckResult(
                        exit_code=0,
                        verdict="PASS",
                        message=(
                            f"SpecLedger PASS ({cert.obligations_verified}/{cert.obligations_total} "
                            f"obligations verified, digest {cert.certificate_hash[:12]})."
                        ),
                        certificate=cert,
                    )
                reasons: list[str] = []
                for sig in cert.satisficing_signals[:8]:
                    reasons.append(f"- [{sig.category.value}] {sig.location}: {sig.explanation}")
                for viol in cert.pack_violations[:8]:
                    reasons.append(
                        f"- [{viol.pack_id}/{viol.rule_id}] {viol.file_path}:{viol.line}: {viol.message}"
                    )
                detail = (
                    "\n".join(reasons) if reasons else "- Missing mandatory obligation evidence."
                )
                return HookCheckResult(
                    exit_code=2,
                    verdict="BLOCK",
                    message=(
                        f"SpecLedger BLOCK ({cert.obligations_missing} missing, "
                        f"{cert.obligations_violated} violated, "
                        f"{len(cert.satisficing_signals)} satisficing signal(s)):\n{detail}"
                    ),
                    certificate=cert,
                )

    # No active ledger DB: run baseline anti-satisficing + agent-hygiene guard.
    compiler = SpecCompiler()
    fallback_ledger = compiler.compile_markdown(
        "# Ad-hoc Hook Guard\n",
        title="Ad-hoc Hook Guard",
        packs=["agent-hygiene"],
    )
    cert = engine.verify(
        fallback_ledger,
        repo_root=resolved_repo,
        summary_text=combined_summary,
        diff_text=diff_text,
    )
    if cert.verdict == "PASS":
        return HookCheckResult(
            exit_code=0,
            verdict="PASS",
            message=f"SpecLedger PASS (baseline hygiene guard, digest {cert.certificate_hash[:12]}).",
            certificate=cert,
        )
    reasons = [
        f"- [{s.category.value}] {s.location}: {s.explanation}"
        for s in cert.satisficing_signals[:8]
    ] + [
        f"- [{v.pack_id}/{v.rule_id}] {v.file_path}:{v.line}: {v.message}"
        for v in cert.pack_violations[:8]
    ]
    return HookCheckResult(
        exit_code=2,
        verdict="BLOCK",
        message="SpecLedger BLOCK (baseline anti-satisficing guard):\n" + "\n".join(reasons),
        certificate=cert,
    )
