"""Deterministic zero-LLM Specification & PRD Compiler for SpecLedger."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from specledger.packs.registry import PackRegistry, get_default_registry
from specledger.types import (
    Ledger,
    Obligation,
    ObligationKind,
    ObligationSeverity,
)

NORMATIVE_SECTION_HEADINGS = re.compile(
    r"^(#{1,4})\s+(?:.*\b)?"
    r"(requirements?|acceptance criteria|constraints?|non-negotiables?|invariants?|edge cases?|security|guarantees?)\b.*$",
    re.IGNORECASE,
)

HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
CHECKLIST_RE = re.compile(r"^\s*[-*+]\s+\[\s*[xX ]?\s*\]\s+(.+?)\s*$")
BULLET_OR_NUM_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(.+?)\s*$")

NORMATIVE_KEYWORD_RE = re.compile(
    r"\b(MUST\s+NOT|SHALL\s+NOT|MUST|SHALL|REQUIRED|NEVER|ALWAYS|SHOULD\s+NOT|SHOULD|FORBIDDEN|PROHIBITED)\b"
)
FORBIDDEN_KEYWORD_RE = re.compile(
    r"\b(MUST\s+NOT|SHALL\s+NOT|NEVER|FORBIDDEN|PROHIBITED|DO\s+NOT|SHOULD\s+NOT)\b",
    re.IGNORECASE,
)
SHOULD_KEYWORD_RE = re.compile(r"\b(SHOULD|RECOMMENDED|PREFERABLY)\b", re.IGNORECASE)

BACKTICK_RE = re.compile(r"`([^`\n]+)`")
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
GLOB_OR_PATH_RE = re.compile(
    r"^(?:[A-Za-z0-9_.*-]+/)+[A-Za-z0-9_.*-]+$|^\*\*?/[A-Za-z0-9_.*-]+$|^[A-Za-z0-9_*-]+\.(?:py|sql|ts|tsx|js|jsx|mjs|cjs|go|rs|json|yaml|yml|md)$"
)

_NON_SYMBOL_WORDS = frozenset(
    {
        "None",
        "True",
        "False",
        "pass",
        "return",
        "raise",
        "assert",
        "except",
        "import",
        "async",
        "await",
        "pytest",
        "mypy",
        "ruff",
        "python",
        "pip",
        "git",
        "json",
        "yaml",
        "sql",
        "http",
        "https",
        "tls",
        "ssl",
        "cors",
        "utf8",
        "sha256",
        "null",
        "undefined",
        "true",
        "false",
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
        "SELECT",
        "INSERT",
        "UPDATE",
        "WHERE",
        "DROP",
        "TRUNCATE",
        "CONCURRENTLY",
        "PASS",
        "BLOCK",
        "MUST",
        "SHOULD",
        "FORBIDDEN",
        "ValueError",
        "TypeError",
        "KeyError",
        "RuntimeError",
        "Exception",
        "NotImplementedError",
        "BaseException",
        "const",
        "let",
        "var",
        "function",
        "interface",
        "type",
        "struct",
        "enum",
        "trait",
        "impl",
        "func",
        "panic",
        "unwrap",
        "expect",
        "unsafe",
        "any",
        "unknown",
        "void",
        "never",
        "string",
        "number",
        "boolean",
        "error",
        "nil",
        "Option",
        "Result",
        "Vec",
        "String",
        "Error",
        "Promise",
    }
)


@runtime_checkable
class LLMCompilerHook(Protocol):
    """Pluggable protocol for optional custom LLM-assisted obligation extraction."""

    def extract_obligations(self, spec_text: str, existing: list[Obligation]) -> list[Obligation]:
        """Return additional obligations extracted from `spec_text`."""
        ...


def _normalize_dedupe_key(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", text.strip().lower())
    cleaned = re.sub(r"[^a-z0-9_ ]+", "", cleaned)
    return cleaned


def _infer_severity(text: str) -> ObligationSeverity:
    if FORBIDDEN_KEYWORD_RE.search(text):
        return ObligationSeverity.FORBIDDEN
    if re.search(r"\b(MUST|SHALL|REQUIRED|ALWAYS)\b", text, re.IGNORECASE):
        return ObligationSeverity.MUST
    if SHOULD_KEYWORD_RE.search(text):
        return ObligationSeverity.SHOULD
    return ObligationSeverity.MUST


def _infer_kind(text: str, section_heading: str) -> ObligationKind:
    combined = f"{section_heading} {text}".lower()
    if any(
        k in combined
        for k in (
            "security",
            "auth",
            "token",
            "secret",
            "password",
            "tls",
            "ssl",
            "injection",
            "sql injection",
            "cors",
            "xss",
            "csrf",
            "sanitize",
            "encrypt",
            "shell=true",
            "eval(",
        )
    ):
        return ObligationKind.SECURITY
    if any(
        k in combined
        for k in ("test", "coverage", "unit test", "pytest", "assertion", "regression")
    ):
        return ObligationKind.TEST_COVERAGE
    if any(
        k in combined
        for k in (
            "edge case",
            "edge-case",
            "empty",
            "null",
            "boundary",
            "timeout",
            "overflow",
            "zero",
        )
    ):
        return ObligationKind.EDGE_CASE
    if any(
        k in combined
        for k in (
            "latency",
            "throughput",
            "performance",
            "o(n)",
            "concurrently",
            "memory",
            "benchmark",
        )
    ):
        return ObligationKind.PERFORMANCE
    if any(
        k in combined
        for k in (
            "endpoint",
            "api",
            "schema",
            "payload",
            "status code",
            "response",
            "contract",
            "json-rpc",
        )
    ):
        return ObligationKind.API_CONTRACT
    if any(
        k in combined
        for k in (
            "invariant",
            "causal",
            "look-ahead",
            "lookahead",
            "idempotent",
            "never",
            "must not",
            "always",
        )
    ):
        return ObligationKind.INVARIANT
    return ObligationKind.REQUIREMENT


def _extract_symbols_and_globs(
    text: str, severity: ObligationSeverity
) -> tuple[list[str], list[str]]:
    symbols: list[str] = []
    globs: list[str] = []
    seen_sym: set[str] = set()
    seen_glob: set[str] = set()

    for match in BACKTICK_RE.finditer(text):
        raw = match.group(1).strip()
        if not raw:
            continue
        if GLOB_OR_PATH_RE.match(raw):
            if raw not in seen_glob:
                seen_glob.add(raw)
                globs.append(raw)
            continue

        if severity == ObligationSeverity.FORBIDDEN:
            continue

        candidate = raw[:-2] if raw.endswith("()") else raw
        if "." in candidate or " " in candidate or "=" in candidate:
            continue
        if not IDENTIFIER_RE.match(candidate):
            continue
        if candidate in _NON_SYMBOL_WORDS or candidate.isupper():
            continue

        # Accept explicit `foo()` syntax, PascalCase classes, or identifiers cued as code symbols
        # while avoiding SQL columns/tables/indexes or config keys.
        prefix = text[max(0, match.start() - 32) : match.start()].lower()
        suffix = text[match.end() : min(len(text), match.end() + 32)].lower()
        has_non_symbol_cue = bool(
            re.search(
                r"\b(?:table|column|index|schema|migration|row|field|header|cookie|env|flag|option|key|bucket|topic|queue)\b",
                f"{prefix} {suffix}",
            )
        )
        has_symbol_cue = bool(
            re.search(
                r"\b(?:function|method|class|def|func|fn|struct|interface|trait|enum|type|component|symbol|implement|expose|provide|export|helper|handler)\s+$",
                prefix,
            )
            or re.search(
                r"^\s+(?:function|method|class|func|fn|struct|interface|trait|enum|type|component|helper|handler|callable)\b",
                suffix,
            )
        )
        is_pascal = (
            candidate[0].isupper()
            and any(c.islower() for c in candidate[1:])
            and any(c.isupper() for c in candidate[1:])
        )
        if (
            not has_non_symbol_cue
            and (raw.endswith("()") or has_symbol_cue or is_pascal)
            and candidate not in seen_sym
        ):
            seen_sym.add(candidate)
            symbols.append(candidate)

    return symbols, globs


def _make_title(text: str) -> str:
    clean = re.sub(r"\s+", " ", text.strip()).rstrip(".")
    if len(clean) <= 84:
        return clean
    return clean[:81].rstrip() + "..."


def _extract_title(spec_text: str, fallback: str) -> str:
    for line in spec_text.splitlines():
        m = HEADING_RE.match(line.strip())
        if m and len(m.group(1)) == 1:
            return m.group(2).strip()
    return fallback


class SpecCompiler:
    """Deterministic compiler turning specs/PRDs/issues + Obligation Packs into a Ledger."""

    def __init__(
        self,
        *,
        registry: PackRegistry | None = None,
        llm_hook: LLMCompilerHook | None = None,
    ) -> None:
        self._registry = registry or get_default_registry()
        self._llm_hook = llm_hook

    @property
    def registry(self) -> PackRegistry:
        """Return the PackRegistry used by this compiler."""
        return self._registry

    def compile_markdown(
        self,
        spec_text: str,
        *,
        title: str | None = None,
        packs: list[str] | None = None,
        source_label: str = "inline-spec",
    ) -> Ledger:
        """Compile Markdown specification text plus optional Obligation Packs into a Ledger."""
        pack_ids = list(dict.fromkeys(packs or []))
        # Validate requested packs upfront so invalid pack names fail loudly.
        resolved_packs = [self._registry.get(pid) for pid in pack_ids]

        raw_candidates: list[tuple[str, str]] = []
        in_normative_section = False
        normative_section_level = 0
        current_heading = ""
        in_code_fence = False

        for raw_line in spec_text.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("```"):
                in_code_fence = not in_code_fence
                continue
            if in_code_fence or not stripped:
                continue

            heading_match = HEADING_RE.match(stripped)
            if heading_match:
                level = len(heading_match.group(1))
                current_heading = heading_match.group(2).strip()
                if NORMATIVE_SECTION_HEADINGS.match(stripped):
                    in_normative_section = True
                    normative_section_level = level
                elif in_normative_section and level <= normative_section_level:
                    in_normative_section = False
                continue

            checklist_match = CHECKLIST_RE.match(raw_line)
            if checklist_match:
                raw_candidates.append((checklist_match.group(1).strip(), current_heading))
                continue

            bullet_match = BULLET_OR_NUM_RE.match(raw_line)
            if bullet_match:
                item_text = bullet_match.group(1).strip()
                if in_normative_section or NORMATIVE_KEYWORD_RE.search(item_text):
                    raw_candidates.append((item_text, current_heading))
                continue

            # Split prose paragraphs into sentences and extract normative statements.
            if NORMATIVE_KEYWORD_RE.search(stripped):
                for sentence in re.split(r"(?<=[.!?])\s+", stripped):
                    sentence_clean = sentence.strip()
                    if sentence_clean and NORMATIVE_KEYWORD_RE.search(sentence_clean):
                        raw_candidates.append((sentence_clean, current_heading))

        obligations: list[Obligation] = []
        seen_keys: set[str] = set()

        def _append_unique(obl: Obligation) -> None:
            key = _normalize_dedupe_key(obl.description)
            if not key or key in seen_keys:
                return
            seen_keys.add(key)
            obligations.append(obl)

        for item_text, heading in raw_candidates:
            severity = _infer_severity(item_text)
            kind = _infer_kind(item_text, heading)
            symbols, globs = _extract_symbols_and_globs(item_text, severity)
            _append_unique(
                Obligation(
                    id="PENDING",
                    title=_make_title(item_text),
                    description=item_text,
                    severity=severity,
                    kind=kind,
                    source_quote=item_text,
                    pack_id=None,
                    target_globs=globs,
                    required_symbols=symbols,
                )
            )

        if self._llm_hook is not None:
            extra = self._llm_hook.extract_obligations(spec_text, list(obligations))
            for obl in extra:
                _append_unique(obl)

        for pack in resolved_packs:
            for rule in pack.rules:
                pack_obl = rule.to_obligation(pack_id=pack.id, obligation_id="PENDING")
                _append_unique(pack_obl)

        # Assign stable deterministic IDs (`OBL-001`, `OBL-002`, ...)
        numbered = [
            obl.model_copy(update={"id": f"OBL-{idx:03d}"})
            for idx, obl in enumerate(obligations, start=1)
        ]

        hash_input = f"{spec_text.strip()}\n--packs:{','.join(pack_ids)}".encode()
        source_hash = hashlib.sha256(hash_input).hexdigest()
        ledger_id = f"ldg-{source_hash[:12]}"
        resolved_title = title or _extract_title(spec_text, fallback=source_label)

        return Ledger(
            ledger_id=ledger_id,
            title=resolved_title,
            source_spec=spec_text,
            source_hash=source_hash,
            active_packs=pack_ids,
            obligations=numbered,
            evidence=[],
        )

    def compile_json(
        self,
        json_text: str,
        *,
        packs: list[str] | None = None,
        source_label: str = "specledger.json",
    ) -> Ledger:
        """Compile a structured `.specledger.json` file into a Ledger."""
        raw: dict[str, Any] = json.loads(json_text)
        file_packs = list(raw.get("packs", raw.get("active_packs", [])))
        merged_pack_ids = list(dict.fromkeys([*file_packs, *(packs or [])]))
        resolved_packs = [self._registry.get(pid) for pid in merged_pack_ids]

        obligations: list[Obligation] = []
        seen_keys: set[str] = set()

        for entry in raw.get("obligations", []):
            if isinstance(entry, str):
                severity = _infer_severity(entry)
                kind = _infer_kind(entry, "")
                symbols, globs = _extract_symbols_and_globs(entry, severity)
                obl = Obligation(
                    id="PENDING",
                    title=_make_title(entry),
                    description=entry,
                    severity=severity,
                    kind=kind,
                    source_quote=entry,
                    target_globs=globs,
                    required_symbols=symbols,
                )
            else:
                entry_data = dict(entry)
                entry_data.setdefault("id", "PENDING")
                entry_data.setdefault("title", _make_title(str(entry_data.get("description", ""))))
                entry_data.setdefault("source_quote", str(entry_data.get("description", "")))
                obl = Obligation.model_validate(entry_data)

            key = _normalize_dedupe_key(obl.description)
            if key and key not in seen_keys:
                seen_keys.add(key)
                obligations.append(obl)

        for pack in resolved_packs:
            for rule in pack.rules:
                pack_obl = rule.to_obligation(pack_id=pack.id, obligation_id="PENDING")
                key = _normalize_dedupe_key(pack_obl.description)
                if key and key not in seen_keys:
                    seen_keys.add(key)
                    obligations.append(pack_obl)

        numbered = [
            obl.model_copy(
                update={
                    "id": obl.id if obl.id != "PENDING" else f"OBL-{idx:03d}",
                }
            )
            for idx, obl in enumerate(obligations, start=1)
        ]

        hash_input = f"{json_text.strip()}\n--packs:{','.join(merged_pack_ids)}".encode()
        source_hash = hashlib.sha256(hash_input).hexdigest()
        ledger_id = str(raw.get("ledger_id") or f"ldg-{source_hash[:12]}")
        title = str(raw.get("title") or source_label)

        return Ledger(
            ledger_id=ledger_id,
            title=title,
            source_spec=json_text,
            source_hash=source_hash,
            active_packs=merged_pack_ids,
            obligations=numbered,
            evidence=[],
        )

    def compile_file(
        self,
        path: str | Path,
        *,
        title: str | None = None,
        packs: list[str] | None = None,
    ) -> Ledger:
        """Compile a Markdown or `.specledger.json` file from disk."""
        file_path = Path(path)
        content = file_path.read_text(encoding="utf-8")
        if file_path.suffix.lower() == ".json":
            return self.compile_json(content, packs=packs, source_label=file_path.name)
        return self.compile_markdown(
            content,
            title=title,
            packs=packs,
            source_label=file_path.name,
        )
