"""Specification Satisficing Detector grounded in arXiv:2611.16289."""

from __future__ import annotations

import re

from specledger.types import (
    EvidenceItem,
    Ledger,
    ObligationSeverity,
    ObligationStatus,
    SatisficingCategory,
    SatisficingSignal,
)

# Rationalization patterns where coding agents excuse dropping or weakening MUST constraints.
RATIONALIZATION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "for_simplicity",
        re.compile(r"\b(?:for\s+simplicity|to\s+keep\s+(?:it|things)\s+simple)\b", re.IGNORECASE),
        "Agent rationalized dropping or simplifying a requirement 'for simplicity'.",
    ),
    (
        "simplified_impl",
        re.compile(
            r"\b(?:simplified\s+(?:implementation|version|approach|handling|check))\b",
            re.IGNORECASE,
        ),
        "Agent admitted to shipping a simplified implementation instead of the full specification.",
    ),
    (
        "left_as_followup",
        re.compile(
            r"\b(?:left\s+(?:as\s+)?(?:a\s+)?follow[- ]?up|follow[- ]?up\s+(?:task|pr|ticket)|deferred?\s+(?:for|to)\s+(?:later|future))\b",
            re.IGNORECASE,
        ),
        "Agent deferred a required obligation to a hypothetical follow-up.",
    ),
    (
        "skipped_for_now",
        re.compile(
            r"\b(?:skipped?\s+for\s+now|omitted?\s+(?:for\s+now|the\s+)?edge\s+cases?|skipping\s+(?:the\s+)?edge\s+cases?)\b",
            re.IGNORECASE,
        ),
        "Agent explicitly skipped or omitted edge cases or checks.",
    ),
    (
        "stubbed_out",
        re.compile(
            r"\b(?:stubbed\s+out|stub\s+implementation|placeholder\s+implementation|placeholder\s+for\s+now)\b",
            re.IGNORECASE,
        ),
        "Agent left a stub or placeholder implementation in place of real logic.",
    ),
    (
        "good_enough",
        re.compile(
            r"\b(?:good\s+enough\s+for\s+now|sufficient\s+for\s+now|should\s+be\s+good\s+enough)\b",
            re.IGNORECASE,
        ),
        "Agent rationalized partial compliance as 'good enough for now'.",
    ),
    (
        "in_real_production",
        re.compile(
            r"\b(?:in\s+a\s+(?:real|production)\s+(?:implementation|system|environment)|in\s+production[,\s]+(?:you|we)\s+would)\b",
            re.IGNORECASE,
        ),
        "Agent deferred production-grade requirement handling with 'in a real/production implementation'.",
    ),
    (
        "happy_path_only",
        re.compile(
            r"\b(?:assuming\s+(?:the\s+)?happy\s+path|happy\s+path\s+only|only\s+handles?\s+(?:the\s+)?happy\s+path)\b",
            re.IGNORECASE,
        ),
        "Agent restricted implementation to happy-path behavior and ignored error/boundary requirements.",
    ),
    (
        "weakened_tests",
        re.compile(
            r"\b(?:disabled\s+(?:the\s+)?failing\s+test|skipped\s+(?:the\s+)?failing\s+test|removed\s+(?:the\s+)?failing\s+assertion)\b",
            re.IGNORECASE,
        ),
        "Agent weakened or disabled tests instead of fixing the underlying requirement.",
    ),
)

NEGATION_PREFIX_RE = re.compile(
    r"\b(?:no|not|never|zero|without|avoided|eliminated|removed|replaced|fixed)\s+(?:any\s+|all\s+)?$",
    re.IGNORECASE,
)


class SatisficingDetector:
    """Detects agent rationalizations and silent omissions of MUST obligations."""

    def audit_text(
        self,
        text: str,
        *,
        location: str = "summary",
    ) -> list[SatisficingSignal]:
        """Scan an agent completion summary, PR body, or commit text for rationalizations."""
        if not text.strip():
            return []

        signals: list[SatisficingSignal] = []
        seen_keys: set[tuple[str, str]] = set()
        counter = 1

        for line_idx, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern, explanation in RATIONALIZATION_PATTERNS:
                for match in pattern.finditer(line):
                    prefix = line[max(0, match.start() - 32) : match.start()]
                    if NEGATION_PREFIX_RE.search(prefix):
                        continue
                    matched = match.group(0)
                    key = (rule_name, matched.lower())
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    signals.append(
                        SatisficingSignal(
                            signal_id=f"SIG-RAT-{counter:03d}",
                            category=SatisficingCategory.RATIONALIZATION,
                            severity=ObligationSeverity.MUST,
                            location=f"{location}:L{line_idx}",
                            matched_text=matched,
                            explanation=explanation,
                            obligation_id=None,
                        )
                    )
                    counter += 1
        return signals

    def detect_silent_omissions(
        self,
        ledger: Ledger,
        validated_evidence: list[EvidenceItem],
        *,
        auto_verified_ids: set[str] | None = None,
        violated_ids: set[str] | None = None,
    ) -> list[SatisficingSignal]:
        """Flag every blocking obligation lacking valid, passing evidence."""
        auto_verified = auto_verified_ids or set()
        violated = violated_ids or set()
        passing_by_obl: set[str] = {ev.obligation_id for ev in validated_evidence if ev.passed}

        signals: list[SatisficingSignal] = []
        counter = 1
        for obl in ledger.obligations:
            if obl.status == ObligationStatus.WAIVED_BY_HUMAN:
                continue
            if not obl.is_blocking:
                continue
            if obl.id in auto_verified or obl.id in passing_by_obl or obl.id in violated:
                continue
            signals.append(
                SatisficingSignal(
                    signal_id=f"SIG-OMI-{counter:03d}",
                    category=SatisficingCategory.SILENT_OMISSION,
                    severity=obl.severity,
                    location=f"ledger:{obl.id}",
                    matched_text=obl.title,
                    explanation=(
                        f"Mandatory obligation {obl.id} ({obl.title!r}) has no valid passing "
                        "evidence linking it to verified implementation lines."
                    ),
                    obligation_id=obl.id,
                )
            )
            counter += 1
        return signals
