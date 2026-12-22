"""Tests for ASTChecker and SatisficingDetector."""

from __future__ import annotations

from specledger.compiler import SpecCompiler
from specledger.types import EvidenceItem, SatisficingCategory
from specledger.verifier.ast_checker import ASTChecker
from specledger.verifier.satisficing_detector import SatisficingDetector


def test_ast_checker_catches_placeholders_silent_except_weakened_checks_and_mocks() -> None:
    bad_source = """
def stub_pass():
    pass

def stub_not_impl():
    raise NotImplementedError("todo")

def swallow_error(x):
    try:
        return int(x)
    except:
        pass

def swallow_return_none(x):
    try:
        return int(x)
    except Exception:
        return None

def mock_helper():
    # TODO: replace later
    return "dummy_token"  # type: ignore

def simplified_gate():
    return True  # simplified
"""
    checker = ASTChecker()
    findings = checker.check_source(bad_source, "app/service.py")
    categories = {f.category for f in findings}
    checks = {f.check_name for f in findings}

    assert SatisficingCategory.PLACEHOLDER_SHORTCUT in categories
    assert SatisficingCategory.WEAKENED_CHECK in categories
    assert SatisficingCategory.MOCK_LEAK in categories
    assert {
        "not_implemented_stub",
        "bare_except",
        "silent_except",
        "todo_shortcut",
        "unscoped_type_ignore",
        "mock_leak",
    } <= checks


def test_ast_checker_allows_clean_code_and_abstract_protocols() -> None:
    clean_source = """
from abc import ABC, abstractmethod
from typing import Protocol


class StorageProtocol(Protocol):
    def save(self, key: str) -> None: ...


class BaseHandler(ABC):
    @abstractmethod
    def handle(self, payload: bytes) -> int:
        raise NotImplementedError


def parse_positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid integer: {raw}") from exc
    if value <= 0:
        raise ValueError("Value must be positive")
    return value
"""
    checker = ASTChecker()
    findings = checker.check_source(clean_source, "app/clean.py")
    assert findings == []


def test_ast_checker_verifies_required_symbols_and_flags_stubs() -> None:
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(
        "# Symbols\n## Requirements\n"
        "- Implement `real_worker` that MUST process jobs.\n"
        "- Implement `stub_worker` that MUST persist metrics.\n"
        "- Implement `missing_worker` that MUST emit alerts.\n"
    )
    py_files = [
        (
            "app/workers.py",
            "def real_worker(x: int) -> int:\n    return x + 1\n\n"
            "def stub_worker(x: int) -> None:\n    pass\n",
        )
    ]
    checker = ASTChecker()
    signals = checker.verify_required_symbols(ledger.obligations, py_files)

    by_symbol = {s.matched_text: s for s in signals}
    assert "real_worker" not in by_symbol
    assert by_symbol["stub_worker"].category == SatisficingCategory.PLACEHOLDER_SHORTCUT
    assert by_symbol["missing_worker"].category == SatisficingCategory.SILENT_OMISSION


def test_satisficing_detector_catches_rationalizations_and_ignores_negations() -> None:
    detector = SatisficingDetector()
    bad_summary = (
        "Implemented core flow. For simplicity, omitted edge cases and left retry backoff "
        "as a follow-up. Stubbed out webhook signature check; good enough for now."
    )
    signals = detector.audit_text(bad_summary, location="pr_body")
    assert len(signals) >= 4
    assert all(s.category == SatisficingCategory.RATIONALIZATION for s in signals)

    clean_summary = (
        "Implemented full retry backoff and HMAC verification. "
        "No placeholder implementation remains and zero skipped for now items exist."
    )
    assert detector.audit_text(clean_summary, location="pr_body") == []


def test_satisficing_detector_flags_silent_omissions() -> None:
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(
        "# Omission Test\n## Requirements\n- MUST validate input.\n- MUST audit every failure.\n"
    )
    detector = SatisficingDetector()
    evidence = [
        EvidenceItem(
            obligation_id="OBL-001",
            file_path="app/v.py",
            line_start=1,
            line_end=3,
            passed=True,
            summary="Validated input",
        )
    ]
    signals = detector.detect_silent_omissions(ledger, evidence)
    assert len(signals) == 1
    assert signals[0].obligation_id == "OBL-002"
    assert signals[0].category == SatisficingCategory.SILENT_OMISSION
