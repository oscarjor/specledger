"""Pydantic models for SpecLedger Obligation Packs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from specledger.types import Obligation, ObligationKind, ObligationSeverity


class PackRule(BaseModel):
    """A declarative or AST-backed verification rule inside an Obligation Pack."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    description: str
    severity: ObligationSeverity = ObligationSeverity.FORBIDDEN
    kind: ObligationKind = ObligationKind.INVARIANT
    check_type: Literal["regex", "ast", "diff_regex"] = "regex"
    pattern: str = ""
    ast_check: str | None = None
    file_globs: list[str] = Field(default_factory=lambda: ["**/*.py"])
    exclude_globs: list[str] = Field(default_factory=list)
    ignore_test_files: bool = False
    ignore_comments: bool = False
    case_insensitive: bool = False
    allow_if_line_matches: str | None = None
    require_file_matches: str | None = None
    message: str

    def to_obligation(self, pack_id: str, obligation_id: str) -> Obligation:
        """Materialize this pack rule into an atomic Ledger Obligation."""
        return Obligation(
            id=obligation_id,
            title=self.title,
            description=self.description,
            severity=self.severity,
            kind=self.kind,
            source_quote=f"[pack:{pack_id}/{self.id}] {self.message}",
            pack_id=pack_id,
            target_globs=list(self.file_globs),
            forbidden_patterns=[self.pattern] if self.pattern else [],
        )


class ObligationPack(BaseModel):
    """A versioned, community-contributable collection of verification rules."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    version: str = "0.1.0"
    description: str
    domain: str
    authors: list[str] = Field(default_factory=lambda: ["SpecLedger Maintainers"])
    tags: list[str] = Field(default_factory=list)
    rules: list[PackRule] = Field(default_factory=list)
