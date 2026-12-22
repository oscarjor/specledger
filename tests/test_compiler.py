"""Tests for the deterministic SpecCompiler and LLMCompilerHook."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from specledger.compiler import SpecCompiler
from specledger.types import Obligation, ObligationKind, ObligationSeverity


def test_compile_markdown_extracts_normative_checklist_and_sections() -> None:
    spec = """# Checkout API v2

## Background
This service processes card payments.

## Requirements
- Implement `retry_with_backoff` that MUST retry transient 5xx responses up to 3 times.
- The endpoint MUST NOT log raw credit card numbers or CVV secrets.
- Responses SHOULD include `X-Request-Id` header for tracing.

## Acceptance Criteria
- [ ] Implement `RefundProcessor` handling partial refunds and zero-amount edge cases.
- [ ] Unit tests MUST cover timeout and idempotency boundaries.
"""
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(spec, packs=["python-strict"])

    assert ledger.title == "Checkout API v2"
    assert ledger.active_packs == ["python-strict"]
    assert ledger.obligations[0].id == "OBL-001"
    # 5 spec obligations + 6 python-strict pack obligations
    assert len(ledger.obligations) == 11

    spec_obls = [o for o in ledger.obligations if o.pack_id is None]
    assert len(spec_obls) == 5

    # Check severity & symbol inference
    assert spec_obls[0].severity == ObligationSeverity.MUST
    assert "retry_with_backoff" in spec_obls[0].required_symbols

    assert spec_obls[1].severity == ObligationSeverity.FORBIDDEN
    assert spec_obls[1].kind == ObligationKind.SECURITY
    assert spec_obls[1].required_symbols == []

    assert spec_obls[2].severity == ObligationSeverity.SHOULD

    assert "RefundProcessor" in spec_obls[3].required_symbols
    assert spec_obls[3].kind == ObligationKind.EDGE_CASE

    assert spec_obls[4].kind == ObligationKind.TEST_COVERAGE


def test_compile_markdown_deduplicates_and_is_deterministic() -> None:
    spec = """# Dedupe Test
## Requirements
- Service MUST validate payloads.
- Service MUST validate payloads.
"""
    compiler = SpecCompiler()
    l1 = compiler.compile_markdown(spec)
    l2 = compiler.compile_markdown(spec)

    assert len(l1.obligations) == 1
    assert l1.ledger_id == l2.ledger_id
    assert l1.source_hash == l2.source_hash
    assert l1.obligations[0].id == "OBL-001"


def test_compile_markdown_ignores_code_fences_and_sql_columns_as_python_symbols() -> None:
    spec = """# Migration Spec
```markdown
- This MUST NOT be extracted from a fenced code block.
```
## Requirements
- Migration MUST add nullable `verified_at` column to `users` table.
- Update `src/api/auth.py` to enforce token expiry.
"""
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(spec)

    assert len(ledger.obligations) == 2
    assert ledger.obligations[0].required_symbols == []
    assert "src/api/auth.py" in ledger.obligations[1].target_globs


def test_compile_json_and_file(tmp_path: Path) -> None:
    payload = {
        "title": "JSON Ledger",
        "packs": ["api-security"],
        "obligations": [
            "Implement `verify_jwt` that MUST reject expired tokens.",
            {
                "title": "No plaintext secrets",
                "description": "Code MUST NOT contain hardcoded tokens.",
                "severity": "FORBIDDEN",
                "kind": "SECURITY",
                "forbidden_patterns": ["HARDCODED_SECRET"],
            },
        ],
    }
    spec_file = tmp_path / ".specledger.json"
    spec_file.write_text(json.dumps(payload), encoding="utf-8")

    compiler = SpecCompiler()
    ledger = compiler.compile_file(spec_file, packs=["agent-hygiene"])

    assert ledger.title == "JSON Ledger"
    assert ledger.active_packs == ["api-security", "agent-hygiene"]
    assert any(o.required_symbols == ["verify_jwt"] for o in ledger.obligations)
    assert any(o.forbidden_patterns == ["HARDCODED_SECRET"] for o in ledger.obligations)


def test_compile_unknown_pack_raises() -> None:
    compiler = SpecCompiler()
    with pytest.raises(KeyError, match="Unknown Obligation Pack"):
        compiler.compile_markdown("# Test\n- MUST pass.\n", packs=["does-not-exist"])


def test_llm_compiler_hook_extension() -> None:
    class StubLLMHook:
        def extract_obligations(
            self, spec_text: str, existing: list[Obligation]
        ) -> list[Obligation]:
            assert "latency" in spec_text
            return [
                Obligation(
                    id="PENDING",
                    title="p99 latency under 50ms",
                    description="Endpoint MUST keep p99 latency under 50ms.",
                    severity=ObligationSeverity.MUST,
                    kind=ObligationKind.PERFORMANCE,
                )
            ]

    compiler = SpecCompiler(llm_hook=StubLLMHook())
    ledger = compiler.compile_markdown("# Perf\nTarget low latency.\n")

    assert len(ledger.obligations) == 1
    assert ledger.obligations[0].id == "OBL-001"
    assert ledger.obligations[0].kind == ObligationKind.PERFORMANCE
