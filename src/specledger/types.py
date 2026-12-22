"""Core Pydantic v2 data models for SpecLedger."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class ObligationSeverity(StrEnum):
    """RFC 2119-inspired obligation severity."""

    MUST = "MUST"
    SHOULD = "SHOULD"
    FORBIDDEN = "FORBIDDEN"


class ObligationKind(StrEnum):
    """Domain classification of an atomic requirement obligation."""

    REQUIREMENT = "REQUIREMENT"
    INVARIANT = "INVARIANT"
    EDGE_CASE = "EDGE_CASE"
    SECURITY = "SECURITY"
    PERFORMANCE = "PERFORMANCE"
    API_CONTRACT = "API_CONTRACT"
    TEST_COVERAGE = "TEST_COVERAGE"


class ObligationStatus(StrEnum):
    """Lifecycle verification status of an obligation."""

    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    VIOLATED = "VIOLATED"
    WAIVED_BY_HUMAN = "WAIVED_BY_HUMAN"


class SatisficingCategory(StrEnum):
    """Taxonomy of specification satisficing behaviors (grounded in arXiv:2611.16289)."""

    RATIONALIZATION = "RATIONALIZATION"
    SILENT_OMISSION = "SILENT_OMISSION"
    WEAKENED_CHECK = "WEAKENED_CHECK"
    PLACEHOLDER_SHORTCUT = "PLACEHOLDER_SHORTCUT"
    MOCK_LEAK = "MOCK_LEAK"


class Obligation(BaseModel):
    """An atomic verifiable obligation extracted from a spec or Obligation Pack."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    description: str
    severity: ObligationSeverity = ObligationSeverity.MUST
    kind: ObligationKind = ObligationKind.REQUIREMENT
    source_quote: str = ""
    pack_id: str | None = None
    target_globs: list[str] = Field(default_factory=list)
    required_symbols: list[str] = Field(default_factory=list)
    forbidden_patterns: list[str] = Field(default_factory=list)
    status: ObligationStatus = ObligationStatus.PENDING

    @property
    def is_blocking(self) -> bool:
        """Return True if this obligation is mandatory for a PASS verdict."""
        return self.severity in (ObligationSeverity.MUST, ObligationSeverity.FORBIDDEN)


class EvidenceItem(BaseModel):
    """Structured code or check evidence linked to a specific obligation."""

    model_config = ConfigDict(extra="forbid")

    obligation_id: str
    file_path: str
    line_start: int = Field(default=1, ge=1)
    line_end: int = Field(default=1, ge=1)
    symbol: str | None = None
    check_name: str = "evidence_link"
    passed: bool = True
    summary: str = ""
    snippet_hash: str = ""
    recorded_at: datetime = Field(default_factory=utc_now)


class SatisficingSignal(BaseModel):
    """Detected specification satisficing indicator in code, diff, or summary."""

    model_config = ConfigDict(extra="forbid")

    signal_id: str
    category: SatisficingCategory
    severity: ObligationSeverity = ObligationSeverity.MUST
    location: str
    matched_text: str
    explanation: str
    obligation_id: str | None = None


class PackViolation(BaseModel):
    """Violation raised by an Obligation Pack rule during static inspection."""

    model_config = ConfigDict(extra="forbid")

    pack_id: str
    rule_id: str
    obligation_id: str | None = None
    severity: ObligationSeverity = ObligationSeverity.FORBIDDEN
    file_path: str
    line: int = Field(default=1, ge=1)
    matched_text: str
    message: str


class Ledger(BaseModel):
    """Compiled Requirement Ledger tracking obligations and attached evidence."""

    model_config = ConfigDict(extra="forbid")

    ledger_id: str
    title: str
    source_spec: str
    source_hash: str
    active_packs: list[str] = Field(default_factory=list)
    obligations: list[Obligation] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    def get_obligation(self, obligation_id: str) -> Obligation | None:
        """Lookup an obligation by its stable ID."""
        for obligation in self.obligations:
            if obligation.id == obligation_id:
                return obligation
        return None


class ProofCertificate(BaseModel):
    """Tamper-evident SHA-256 verification certificate for a Ledger."""

    model_config = ConfigDict(extra="forbid")

    certificate_id: str
    ledger_id: str
    verdict: Literal["PASS", "BLOCK"]
    obligations_total: int
    obligations_must_total: int
    obligations_verified: int
    obligations_violated: int
    obligations_missing: int
    satisficing_signals: list[SatisficingSignal] = Field(default_factory=list)
    pack_violations: list[PackViolation] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    certificate_hash: str
    markdown_report: str
    generated_at: datetime = Field(default_factory=utc_now)
