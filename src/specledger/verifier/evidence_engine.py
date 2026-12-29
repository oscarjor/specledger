"""Semi-formal Evidence Engine and SHA-256 Proof Certificate generator."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Literal

from specledger.packs.models import ObligationPack, PackRule
from specledger.packs.registry import PackRegistry, get_default_registry
from specledger.types import (
    EvidenceItem,
    Ledger,
    ObligationSeverity,
    ObligationStatus,
    PackViolation,
    ProofCertificate,
    SatisficingCategory,
    SatisficingSignal,
    utc_now,
)
from specledger.verifier.ast_checker import (
    ASTChecker,
    SymbolLocation,
    is_test_path,
    read_python_files,
)
from specledger.verifier.multilang import (
    MultiLangVerifier,
    detect_language,
    read_multilang_files,
)
from specledger.verifier.satisficing_detector import SatisficingDetector

IGNORED_SCAN_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "node_modules",
        ".specledger",
        "target",
        ".next",
    }
)

REMEDIATION_HINTS: dict[str, str] = {
    # Python strict
    "py-bare-except": "Replace bare `except:` with a specific exception type and log or re-raise.",
    "bare_except": "Replace bare `except:` with a specific exception type and log or re-raise.",
    "py-silent-except": "Log the exception with context or re-raise instead of silently returning None or `pass`.",
    "silent_except": "Log the exception with context or re-raise instead of silently returning None or `pass`.",
    "py-placeholder-stub": "Replace the placeholder stub (`pass`/`...`/`NotImplementedError`) with the complete implementation.",
    "not_implemented_stub": "Replace the placeholder stub (`pass`/`...`/`NotImplementedError`) with the complete implementation.",
    "py-mutable-default": "Default the parameter to `None` and initialize a fresh list/dict/set inside the function body.",
    "mutable_default": "Default the parameter to `None` and initialize a fresh list/dict/set inside the function body.",
    "py-unscoped-type-ignore": "Fix the type error or scope `# type: ignore[error-code]` with an explicit mypy code.",
    "unscoped_type_ignore": "Fix the type error or scope `# type: ignore[error-code]` with an explicit mypy code.",
    "bare_noqa": "Fix the lint issue or specify explicit rule codes (e.g. `# noqa: F401`).",
    "py-non-test-assert": "Replace `assert` with an explicit `if ...: raise ValueError(...)` runtime check.",
    "non_test_assert": "Replace `assert` with an explicit `if ...: raise ValueError(...)` runtime check.",
    # API security
    "sec-tls-verify-false": "Remove `verify=False` (use `verify=True` or pass a trusted CA bundle path).",
    "sec-subprocess-shell-true": "Pass an argv list to `subprocess.run([...], shell=False)` instead of `shell=True`.",
    "shell_true": "Pass an argv list to `subprocess.run([...], shell=False)` instead of `shell=True`.",
    "sec-eval-exec": "Remove `eval()`/`exec()` and use safe parsing such as `json.loads` or `ast.literal_eval`.",
    "eval_exec": "Remove `eval()`/`exec()` and use safe parsing such as `json.loads` or `ast.literal_eval`.",
    "sec-hardcoded-secret": "Load the credential from environment variables or a secret manager instead of hardcoding it.",
    "sec-sql-injection": "Use parameterized SQL placeholders instead of f-strings, `.format()`, or `%` interpolation.",
    "sql_string_format": "Use parameterized SQL placeholders instead of string interpolation.",
    "sec-wildcard-cors-credentials": "Replace wildcard `allow_origins=['*']` with an explicit allowlist of trusted origins.",
    # SQL migrations
    "sql-unguarded-drop": "Remove the destructive DROP statement or guard it with an approved backup/waiver marker.",
    "sql-truncate-table": "Avoid `TRUNCATE TABLE` in migrations; use targeted deletions or an explicit waiver.",
    "sql-delete-without-where": "Add a scoped `WHERE` clause to the `DELETE FROM` statement.",
    "sql-create-index-concurrently": "Use `CREATE INDEX CONCURRENTLY` to avoid write-locking production tables.",
    # Quant causality
    "quant-future-shift": "Replace negative `.shift(-k)` with a causal lag `.shift(+k)` using only past bars.",
    "quant_shift_negative": "Replace negative `.shift(-k)` with a causal lag `.shift(+k)` using only past bars.",
    "quant-centered-rolling": "Set `center=False` in `.rolling(...)` so calculations only consume past observations.",
    "quant_rolling_center": "Set `center=False` in `.rolling(...)` so calculations only consume past observations.",
    "quant-bfill-leak": "Replace `.bfill()` / `fillna(method='bfill')` with causal `.ffill()` or explicit fill values.",
    "quant_bfill": "Replace `.bfill()` / `fillna(method='bfill')` with causal `.ffill()` or explicit fill values.",
    "quant-global-scaler-leak": "Fit the scaler strictly on `X_train` (`scaler.fit_transform(X_train)`) and transform `X_test` separately.",
    "quant_global_scaler": "Fit the scaler strictly on `X_train` (`scaler.fit_transform(X_train)`) and transform `X_test` separately.",
    # Agent hygiene
    "hygiene-skipped-tests": "Remove `@pytest.mark.skip`/`xfail` and fix the implementation so the test passes.",
    "hygiene-deleted-assertions": "Restore the deleted test assertion and make the implementation satisfy it.",
    "hygiene-rationalization-comment": "Remove the shortcut comment and implement the full requirement.",
    "hygiene-git-history-mining": "Remove `.git` history inspection and satisfy requirements strictly from the spec.",
    # TypeScript / JavaScript / React / Next.js
    "ts-no-ts-ignore": "Fix the TypeScript type error instead of suppressing it with `@ts-ignore`.",
    "ts_ignore": "Fix the TypeScript type error instead of suppressing it with `@ts-ignore`.",
    "ts-no-ts-nocheck": "Remove `@ts-nocheck` and resolve the file's TypeScript diagnostics.",
    "ts_nocheck": "Remove `@ts-nocheck` and resolve the file's TypeScript diagnostics.",
    "ts-no-any-bypass": "Replace `: any` / `as any` with concrete types, generics, or `unknown` with runtime narrowing.",
    "ts_any_bypass": "Replace `: any` / `as any` with concrete types, generics, or `unknown` with runtime narrowing.",
    "ts-no-empty-catch": "Log, handle, or rethrow the caught error instead of leaving an empty `catch {}` block.",
    "ts_empty_catch": "Log, handle, or rethrow the caught error instead of leaving an empty `catch {}` block.",
    "ts-no-stub-error": "Replace the `Not implemented` throw or empty body with the full production implementation.",
    "ts_not_implemented_stub": "Replace the `Not implemented` throw or empty body with the full production implementation.",
    "ts-no-console-log": "Remove `console.log(...)` debug output or replace it with a structured logger.",
    "ts_console_log": "Remove `console.log(...)` debug output or replace it with a structured logger.",
    "react-no-dangerously-set-inner-html": "Render safe JSX or sanitize HTML with DOMPurify instead of raw `dangerouslySetInnerHTML`.",
    "ts_dangerously_set_inner_html": "Render safe JSX or sanitize HTML with DOMPurify instead of raw `dangerouslySetInnerHTML`.",
    "dom-no-inner-html": "Use `textContent` or safe DOM APIs instead of assigning strings to `innerHTML`.",
    "ts_inner_html": "Use `textContent` or safe DOM APIs instead of assigning strings to `innerHTML`.",
    "js-no-eval-function": "Remove `eval()`/`new Function()` and use `JSON.parse()` or static dispatch.",
    "ts_eval_function": "Remove `eval()`/`new Function()` and use `JSON.parse()` or static dispatch.",
    "nextjs-no-public-secret": "Remove the `NEXT_PUBLIC_` prefix and read this secret strictly on the server.",
    "nextjs_public_secret": "Remove the `NEXT_PUBLIC_` prefix and read this secret strictly on the server.",
    "nextjs-no-unvalidated-redirect": "Validate redirect targets against an explicit allowlist of relative paths or trusted hosts.",
    "nextjs_unvalidated_redirect": "Validate redirect targets against an explicit allowlist of relative paths or trusted hosts.",
    "js-no-tls-reject-unauthorized-false": "Remove `rejectUnauthorized: false` so TLS certificates are strictly verified.",
    "ts_reject_unauthorized_false": "Remove `rejectUnauthorized: false` so TLS certificates are strictly verified.",
    # Go
    "go_ignored_error": "Capture and check the returned error (`if err != nil { return err }`) instead of discarding it with `_`.",
    "go_panic_stub": 'Replace `panic("not implemented")` / `panic("TODO")` with the full implementation and error return.',
    "go_nolint": "Fix the underlying linter diagnostic instead of suppressing it with `//nolint`.",
    "go_insecure_tls": "Remove `InsecureSkipVerify: true` so TLS certificates are verified.",
    "go_sql_injection": "Use parameterized SQL placeholders (`$1` / `?`) instead of `fmt.Sprintf` or string concatenation.",
    # Rust
    "rust-no-todo-macro": "Replace `todo!()` with the complete production implementation.",
    "rust_todo_macro": "Replace `todo!()` with the complete production implementation.",
    "rust-no-unimplemented-macro": "Replace `unimplemented!()` with the complete production implementation.",
    "rust_unimplemented_macro": "Replace `unimplemented!()` with the complete production implementation.",
    "rust-no-prod-unwrap": "Replace `.unwrap()` / `.expect(...)` with `?`, `.ok_or_else(...)`, or explicit `match` error handling.",
    "rust_prod_unwrap": "Replace `.unwrap()` / `.expect(...)` with `?`, `.ok_or_else(...)`, or explicit `match` error handling.",
    "rust-no-undocumented-unsafe": "Add a `// SAFETY: ...` comment directly above `unsafe {` documenting the soundness invariant (or refactor to safe Rust).",
    "rust_undocumented_unsafe": "Add a `// SAFETY: ...` comment directly above `unsafe {` documenting the soundness invariant (or refactor to safe Rust).",
    "rust-no-allow-warnings": "Remove `#[allow(warnings)]` and fix the compiler or clippy warnings directly.",
    "rust_allow_warnings": "Remove `#[allow(warnings)]` and fix the compiler or clippy warnings directly.",
    # General shortcuts
    "todo_shortcut": "Resolve the TODO/FIXME/HACK marker and complete the implementation.",
    "mock_leak": "Replace the hardcoded mock/dummy shortcut with the real production implementation.",
}


def get_remediation_hint(
    rule_or_check_id: str,
    *,
    category: SatisficingCategory | None = None,
    explanation: str = "",
    obligation_id: str | None = None,
    matched_text: str = "",
) -> str:
    """Return a concise, actionable 1-line remediation hint for a violation or signal."""
    if rule_or_check_id in REMEDIATION_HINTS:
        return REMEDIATION_HINTS[rule_or_check_id]

    lower_exp = explanation.lower()
    if "bare `except:`" in lower_exp:
        return REMEDIATION_HINTS["bare_except"]
    if "silently swallowed" in lower_exp or "empty `catch`" in lower_exp:
        return (
            REMEDIATION_HINTS["ts_empty_catch"]
            if "catch" in lower_exp
            else REMEDIATION_HINTS["silent_except"]
        )
    if "`.unwrap()`" in lower_exp:
        return REMEDIATION_HINTS["rust_prod_unwrap"]
    if "`todo!()`" in lower_exp:
        return REMEDIATION_HINTS["rust_todo_macro"]
    if "`unimplemented!()`" in lower_exp:
        return REMEDIATION_HINTS["rust_unimplemented_macro"]
    if "`// safety:`" in lower_exp:
        return REMEDIATION_HINTS["rust_undocumented_unsafe"]
    if "`#[allow(warnings)]`" in lower_exp:
        return REMEDIATION_HINTS["rust_allow_warnings"]
    if "`@ts-ignore`" in lower_exp:
        return REMEDIATION_HINTS["ts_ignore"]
    if "`@ts-nocheck`" in lower_exp:
        return REMEDIATION_HINTS["ts_nocheck"]
    if "`throw new error('not implemented')`" in lower_exp:
        return REMEDIATION_HINTS["ts_not_implemented_stub"]
    if "`as any`" in lower_exp or "type-safety bypass" in lower_exp:
        return REMEDIATION_HINTS["ts_any_bypass"]
    if "`dangerouslysetinnerhtml`" in lower_exp:
        return REMEDIATION_HINTS["ts_dangerously_set_inner_html"]
    if "`innerhtml`" in lower_exp:
        return REMEDIATION_HINTS["ts_inner_html"]
    if "`eval()`" in lower_exp or "`new function()`" in lower_exp:
        return REMEDIATION_HINTS["ts_eval_function"]
    if "`rejectunauthorized: false`" in lower_exp:
        return REMEDIATION_HINTS["ts_reject_unauthorized_false"]
    if "`insecureskipverify: true`" in lower_exp:
        return REMEDIATION_HINTS["go_insecure_tls"]
    if "`//nolint`" in lower_exp:
        return REMEDIATION_HINTS["go_nolint"]
    if "blank identifier `_`" in lower_exp:
        return REMEDIATION_HINTS["go_ignored_error"]
    if "`fmt.sprintf`" in lower_exp:
        return REMEDIATION_HINTS["go_sql_injection"]
    if "panic('not implemented'" in lower_exp:
        return REMEDIATION_HINTS["go_panic_stub"]
    if "todo/fixme/hack" in lower_exp:
        return REMEDIATION_HINTS["todo_shortcut"]
    if "unscoped `# type: ignore`" in lower_exp:
        return REMEDIATION_HINTS["unscoped_type_ignore"]
    if "blanket `# noqa`" in lower_exp:
        return REMEDIATION_HINTS["bare_noqa"]

    if category == SatisficingCategory.SILENT_OMISSION:
        if "required symbol" in lower_exp and matched_text:
            obl_suffix = f" for {obligation_id}" if obligation_id else ""
            return f"Implement non-stub symbol `{matched_text}`{obl_suffix} in a production source file."
        if obligation_id:
            return f"Implement `{obligation_id}` completely and submit disk-verified file:line evidence."
        return "Implement the omitted mandatory obligation and attach disk-verified evidence."
    if category == SatisficingCategory.PLACEHOLDER_SHORTCUT:
        return "Replace the placeholder stub or TODO with the full production implementation."
    if category == SatisficingCategory.RATIONALIZATION:
        return "Remove the rationalization shortcut and complete all mandatory requirements before finishing."
    if category == SatisficingCategory.MOCK_LEAK:
        return REMEDIATION_HINTS["mock_leak"]
    if category == SatisficingCategory.WEAKENED_CHECK:
        return "Restore strict error/type/security validation instead of bypassing the check."
    return explanation or "Resolve the violated requirement and re-run `specledger verify`."


def format_remediation_lines(
    certificate: ProofCertificate, *, limit: int | None = None
) -> list[str]:
    """Build deduplicated, actionable 1-line remediation instructions for a BLOCK certificate."""
    lines: list[str] = []
    seen: set[tuple[str, str]] = set()

    for viol in certificate.pack_violations:
        loc = f"{viol.file_path}:{viol.line}"
        hint = get_remediation_hint(viol.rule_id, explanation=viol.message)
        key = (loc, hint)
        if key in seen:
            continue
        seen.add(key)
        rule_tag = f"{viol.pack_id}/{viol.rule_id}"
        lines.append(f"`{loc}` [`{rule_tag}`] Fix: {hint}")

    for sig in certificate.satisficing_signals:
        loc = sig.location.replace(":L", ":")
        hint = get_remediation_hint(
            sig.signal_id,
            category=sig.category,
            explanation=sig.explanation,
            obligation_id=sig.obligation_id,
            matched_text=sig.matched_text,
        )
        key = (loc, hint)
        if key in seen:
            continue
        seen.add(key)
        tag = (
            f"{sig.category.value}/{sig.obligation_id}" if sig.obligation_id else sig.category.value
        )
        lines.append(f"`{loc}` [`{tag}`] Fix: {hint}")

    return lines[:limit] if limit is not None else lines


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX glob pattern with `**` (zero or more dirs) into a compiled regex."""
    normalized = pattern.replace("\\", "/")
    out: list[str] = ["^"]
    i = 0
    n = len(normalized)
    while i < n:
        if normalized[i : i + 3] == "**/":
            out.append("(?:.+/)?")
            i += 3
        elif normalized[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif normalized[i] == "*":
            out.append("[^/]*")
            i += 1
        elif normalized[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(normalized[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _matches_any_glob(rel_path: str, globs: list[str]) -> bool:
    if not globs:
        return True
    normalized = rel_path.replace("\\", "/")
    for pattern in globs:
        if _glob_to_regex(pattern).match(normalized):
            return True
        if fnmatch.fnmatch(normalized, pattern):
            return True
    return False


def _strip_comment_tail(line: str, rel_path: str) -> str:
    lower = rel_path.lower()
    if lower.endswith(".sql"):
        idx = line.find("--")
        return line[:idx] if idx != -1 else line
    if lower.endswith(".py"):
        # Inline comment strip preserving strings containing '#'
        in_single = False
        in_double = False
        escaped = False
        for i, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                return line[:i]
    elif lower.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs")):
        in_single = False
        in_double = False
        in_backtick = False
        escaped = False
        n = len(line)
        for i, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and (in_single or in_double or in_backtick):
                escaped = True
                continue
            if ch == "'" and not in_double and not in_backtick:
                in_single = not in_single
            elif ch == '"' and not in_single and not in_backtick:
                in_double = not in_double
            elif ch == "`" and not in_single and not in_double:
                in_backtick = not in_backtick
            elif (
                ch == "/"
                and i + 1 < n
                and line[i + 1] == "/"
                and not in_single
                and not in_double
                and not in_backtick
            ):
                return line[:i]
    return line


def _collect_repo_files(repo_root: Path) -> list[tuple[str, str]]:
    files: list[tuple[str, str]] = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if any(part in IGNORED_SCAN_DIRS for part in rel.parts):
            continue
        if path.suffix.lower() not in (
            ".py",
            ".sql",
            ".ts",
            ".tsx",
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            ".go",
            ".rs",
            ".json",
            ".yml",
            ".yaml",
            ".md",
        ):
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        files.append((rel.as_posix(), content))
    return files


def compute_certificate_hash(certificate: ProofCertificate, source_hash: str) -> str:
    """Compute a deterministic tamper-evident SHA-256 hash over certificate verdict & artifacts."""
    canonical_payload = {
        "certificate_id": certificate.certificate_id,
        "ledger_id": certificate.ledger_id,
        "source_hash": source_hash,
        "verdict": certificate.verdict,
        "obligations_total": certificate.obligations_total,
        "obligations_must_total": certificate.obligations_must_total,
        "obligations_verified": certificate.obligations_verified,
        "obligations_violated": certificate.obligations_violated,
        "obligations_missing": certificate.obligations_missing,
        "satisficing_signals": sorted(
            (s.category.value, s.location, s.matched_text, s.obligation_id or "")
            for s in certificate.satisficing_signals
        ),
        "pack_violations": sorted(
            (v.pack_id, v.rule_id, v.file_path, v.line, v.matched_text)
            for v in certificate.pack_violations
        ),
        "evidence": sorted(
            (
                e.obligation_id,
                e.file_path,
                e.line_start,
                e.line_end,
                e.check_name,
                e.passed,
                e.snippet_hash,
            )
            for e in certificate.evidence
        ),
    }
    raw = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"))
    return _sha256_text(raw)


def verify_certificate_integrity(certificate: ProofCertificate, ledger: Ledger) -> bool:
    """Verify that a ProofCertificate's SHA-256 digest matches its contents and ledger hash."""
    expected = compute_certificate_hash(certificate, ledger.source_hash)
    return certificate.certificate_hash == expected


class EvidenceEngine:
    """Orchestrates AST analysis, Obligation Packs, Satisficing detection, and Proof Certificates."""

    def __init__(self, *, registry: PackRegistry | None = None) -> None:
        self._registry = registry
        self._ast_checker = ASTChecker()
        self._multilang_verifier = MultiLangVerifier()
        self._satisficing_detector = SatisficingDetector()

    def _get_registry(self, repo_root: Path | None) -> PackRegistry:
        if self._registry is not None:
            return self._registry
        return get_default_registry(repo_root=repo_root)

    def _validate_evidence_item(
        self,
        item: EvidenceItem,
        repo_root: Path | None,
    ) -> EvidenceItem:
        """Validate file path, line bounds, optional symbol, and compute SHA-256 snippet_hash."""
        if repo_root is None:
            snippet_hash = item.snippet_hash or _sha256_text(
                f"{item.file_path}:{item.line_start}-{item.line_end}:{item.summary}"
            )
            return item.model_copy(update={"snippet_hash": snippet_hash})

        if item.line_start < 1 or item.line_end < item.line_start:
            return item.model_copy(
                update={
                    "passed": False,
                    "summary": (
                        f"Invalid line range {item.line_start}-{item.line_end} "
                        f"for {item.file_path}."
                    ),
                }
            )

        try:
            resolved_root = repo_root.resolve()
            target = (resolved_root / item.file_path).resolve()
            target.relative_to(resolved_root)
        except ValueError:
            return item.model_copy(
                update={
                    "passed": False,
                    "summary": f"Evidence path {item.file_path!r} escapes repository root.",
                }
            )

        if not target.is_file():
            return item.model_copy(
                update={
                    "passed": False,
                    "summary": f"Evidence file {item.file_path!r} does not exist on disk.",
                }
            )

        try:
            lines = target.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            return item.model_copy(
                update={
                    "passed": False,
                    "summary": f"Unable to read evidence file {item.file_path!r}: {exc}",
                }
            )

        if item.line_end > len(lines):
            return item.model_copy(
                update={
                    "passed": False,
                    "summary": (
                        f"Evidence line range {item.line_start}-{item.line_end} exceeds "
                        f"{item.file_path} ({len(lines)} lines)."
                    ),
                }
            )

        snippet = "\n".join(lines[item.line_start - 1 : item.line_end])
        if not snippet.strip():
            return item.model_copy(
                update={
                    "passed": False,
                    "summary": f"Evidence snippet at {item.file_path}:{item.line_start}-{item.line_end} is empty.",
                }
            )

        if item.symbol and item.symbol not in snippet:
            # Also verify if symbol exists anywhere in that file if line range points to body
            full_text = "\n".join(lines)
            if item.symbol not in full_text:
                return item.model_copy(
                    update={
                        "passed": False,
                        "summary": f"Referenced symbol `{item.symbol}` not found in {item.file_path}.",
                    }
                )

        return item.model_copy(update={"snippet_hash": _sha256_text(snippet)})

    def _run_pack_rule(
        self,
        pack: ObligationPack,
        rule: PackRule,
        obligation_id: str | None,
        repo_files: list[tuple[str, str]],
        diff_text: str,
    ) -> list[PackViolation]:
        violations: list[PackViolation] = []

        if rule.check_type == "diff_regex":
            if not diff_text:
                return []
            flags = re.MULTILINE | (re.IGNORECASE if rule.case_insensitive else 0)
            compiled = re.compile(rule.pattern, flags)
            current_file = "diff"
            for line_no, raw_line in enumerate(diff_text.splitlines(), start=1):
                if raw_line.startswith("+++ b/"):
                    current_file = raw_line[6:].strip()
                    continue
                if raw_line.startswith("--- ") or raw_line.startswith("+++ "):
                    continue
                if compiled.search(raw_line):
                    violations.append(
                        PackViolation(
                            pack_id=pack.id,
                            rule_id=rule.id,
                            obligation_id=obligation_id,
                            severity=rule.severity,
                            file_path=current_file,
                            line=line_no,
                            matched_text=raw_line.strip(),
                            message=rule.message,
                        )
                    )
            return violations

        for rel_path, content in repo_files:
            if not _matches_any_glob(rel_path, rule.file_globs):
                continue
            if rule.exclude_globs and _matches_any_glob(rel_path, rule.exclude_globs):
                continue
            test_file = is_test_path(rel_path)
            if rule.ignore_test_files and test_file:
                continue

            if rule.check_type == "ast":
                if not rule.ast_check:
                    continue
                lang = detect_language(rel_path)
                if lang == "python":
                    ast_findings = self._ast_checker.run_pack_check(
                        rule.ast_check,
                        content,
                        rel_path,
                        is_test_file=test_file,
                    )
                elif lang in ("typescript", "javascript", "go", "rust"):
                    ast_findings = self._multilang_verifier.run_pack_check(
                        rule.ast_check,
                        content,
                        rel_path,
                        is_test_file=test_file,
                        language=lang,
                    )
                else:
                    continue
                for finding in ast_findings:
                    violations.append(
                        PackViolation(
                            pack_id=pack.id,
                            rule_id=rule.id,
                            obligation_id=obligation_id,
                            severity=rule.severity,
                            file_path=finding.file_path,
                            line=finding.line,
                            matched_text=finding.matched_text,
                            message=rule.message,
                        )
                    )
                continue

            # Regex rule
            regex_flags = re.IGNORECASE if rule.case_insensitive else re.NOFLAG
            if rule.require_file_matches and not re.search(
                rule.require_file_matches, content, regex_flags
            ):
                continue

            compiled = re.compile(rule.pattern, regex_flags)
            allow_re = (
                re.compile(rule.allow_if_line_matches, regex_flags)
                if rule.allow_if_line_matches
                else None
            )

            # For SQL multi-line statements, inspect per-statement if `.sql`, else line-by-line
            if rel_path.endswith(".sql") and "DELETE" in rule.pattern.upper():
                offset = 0
                for stmt in content.split(";"):
                    stmt_lines = content[:offset].count("\n") + 1
                    offset += len(stmt) + 1
                    cleaned_stmt = "\n".join(
                        _strip_comment_tail(ln, rel_path) for ln in stmt.splitlines()
                    )
                    if allow_re and allow_re.search(stmt):
                        continue
                    m = compiled.search(cleaned_stmt)
                    if m:
                        first_line = next(
                            (ln.strip() for ln in stmt.splitlines() if ln.strip()),
                            m.group(0),
                        )
                        violations.append(
                            PackViolation(
                                pack_id=pack.id,
                                rule_id=rule.id,
                                obligation_id=obligation_id,
                                severity=rule.severity,
                                file_path=rel_path,
                                line=stmt_lines,
                                matched_text=first_line,
                                message=rule.message,
                            )
                        )
                continue

            for line_no, raw_line in enumerate(content.splitlines(), start=1):
                if allow_re and allow_re.search(raw_line):
                    continue
                target_line = (
                    _strip_comment_tail(raw_line, rel_path) if rule.ignore_comments else raw_line
                )
                if compiled.search(target_line):
                    violations.append(
                        PackViolation(
                            pack_id=pack.id,
                            rule_id=rule.id,
                            obligation_id=obligation_id,
                            severity=rule.severity,
                            file_path=rel_path,
                            line=line_no,
                            matched_text=raw_line.strip(),
                            message=rule.message,
                        )
                    )

        return violations

    def verify(
        self,
        ledger: Ledger,
        *,
        repo_root: Path | None = None,
        summary_text: str = "",
        diff_text: str = "",
        extra_evidence: list[EvidenceItem] | None = None,
        run_command: list[str] | None = None,
        check_ast: bool = True,
    ) -> ProofCertificate:
        """Execute full semi-formal verification and issue a SHA-256 ProofCertificate."""
        registry = self._get_registry(repo_root)
        repo_files = _collect_repo_files(repo_root) if repo_root is not None else []
        py_files = read_python_files(repo_root) if repo_root is not None else []
        multilang_files = read_multilang_files(repo_root) if repo_root is not None else []

        # 1. Validate submitted evidence against disk when repo_root is available.
        submitted_evidence = [*ledger.evidence, *(extra_evidence or [])]
        validated_evidence: list[EvidenceItem] = [
            self._validate_evidence_item(item, repo_root) for item in submitted_evidence
        ]

        satisficing_signals: list[SatisficingSignal] = []
        pack_violations: list[PackViolation] = []
        violated_obl_ids: set[str] = set()
        auto_verified_obl_ids: set[str] = set()

        # Map pack rule obligations in ledger by `(pack_id, rule_id)` using source_quote marker.
        pack_rule_to_obl_id: dict[tuple[str, str], str] = {}
        for obl in ledger.obligations:
            if obl.pack_id and obl.source_quote.startswith(f"[pack:{obl.pack_id}/"):
                end_bracket = obl.source_quote.find("]")
                if end_bracket != -1:
                    rule_key = obl.source_quote[len(f"[pack:{obl.pack_id}/") : end_bracket]
                    pack_rule_to_obl_id[(obl.pack_id, rule_key)] = obl.id

        # 2. Execute active Obligation Packs.
        for pack_id in ledger.active_packs:
            if not registry.has(pack_id):
                continue
            pack = registry.get(pack_id)
            for rule in pack.rules:
                obl_id = pack_rule_to_obl_id.get((pack.id, rule.id))
                rule_violations = self._run_pack_rule(
                    pack,
                    rule,
                    obl_id,
                    repo_files,
                    diff_text,
                )
                if rule_violations:
                    pack_violations.extend(rule_violations)
                    if obl_id:
                        violated_obl_ids.add(obl_id)
                        first_v = rule_violations[0]
                        validated_evidence.append(
                            EvidenceItem(
                                obligation_id=obl_id,
                                file_path=first_v.file_path,
                                line_start=first_v.line,
                                line_end=first_v.line,
                                check_name=f"pack:{pack.id}/{rule.id}",
                                passed=False,
                                summary=first_v.message,
                                snippet_hash=_sha256_text(first_v.matched_text),
                            )
                        )
                elif obl_id:
                    auto_verified_obl_ids.add(obl_id)
                    validated_evidence.append(
                        EvidenceItem(
                            obligation_id=obl_id,
                            file_path=repo_root.name if repo_root else "workspace",
                            line_start=1,
                            line_end=1,
                            check_name=f"pack:{pack.id}/{rule.id}",
                            passed=True,
                            summary=f"Pack rule `{pack.id}/{rule.id}` passed across {len(repo_files)} scanned file(s).",
                            snippet_hash=_sha256_text(f"{pack.id}/{rule.id}:clean"),
                        )
                    )

        # 3. Check custom spec-level forbidden_patterns on non-pack FORBIDDEN obligations.
        for obl in ledger.obligations:
            if obl.pack_id is not None or obl.severity != ObligationSeverity.FORBIDDEN:
                continue
            if not obl.forbidden_patterns:
                continue
            matched_violation = False
            for pattern in obl.forbidden_patterns:
                compiled = re.compile(pattern)
                for rel_path, content in repo_files:
                    if obl.target_globs and not _matches_any_glob(rel_path, obl.target_globs):
                        continue
                    for line_no, raw_line in enumerate(content.splitlines(), start=1):
                        if compiled.search(raw_line):
                            matched_violation = True
                            violated_obl_ids.add(obl.id)
                            pack_violations.append(
                                PackViolation(
                                    pack_id="spec-forbidden",
                                    rule_id=obl.id,
                                    obligation_id=obl.id,
                                    severity=ObligationSeverity.FORBIDDEN,
                                    file_path=rel_path,
                                    line=line_no,
                                    matched_text=raw_line.strip(),
                                    message=obl.description,
                                )
                            )
            if not matched_violation:
                auto_verified_obl_ids.add(obl.id)
                validated_evidence.append(
                    EvidenceItem(
                        obligation_id=obl.id,
                        file_path=repo_root.name if repo_root else "workspace",
                        line_start=1,
                        line_end=1,
                        check_name="spec_forbidden_scan",
                        passed=True,
                        summary=f"Zero occurrences of forbidden patterns for {obl.id}.",
                        snippet_hash=_sha256_text(f"{obl.id}:clean"),
                    )
                )

        # 4. Run core Python AST + multi-language structural checks + polyglot symbol verification.
        if check_ast and repo_root is not None:
            ast_counter = 1
            for rel_path, source in py_files:
                findings = self._ast_checker.check_source(source, rel_path)
                for finding in findings:
                    satisficing_signals.append(
                        SatisficingSignal(
                            signal_id=f"SIG-AST-{ast_counter:03d}",
                            category=finding.category,
                            severity=ObligationSeverity.MUST,
                            location=f"{finding.file_path}:L{finding.line}",
                            matched_text=finding.matched_text,
                            explanation=finding.explanation,
                            obligation_id=None,
                        )
                    )
                    ast_counter += 1

            for rel_path, source in multilang_files:
                findings = self._multilang_verifier.check_source(source, rel_path)
                for finding in findings:
                    satisficing_signals.append(
                        SatisficingSignal(
                            signal_id=f"SIG-AST-{ast_counter:03d}",
                            category=finding.category,
                            severity=ObligationSeverity.MUST,
                            location=f"{finding.file_path}:L{finding.line}",
                            matched_text=finding.matched_text,
                            explanation=finding.explanation,
                            obligation_id=None,
                        )
                    )
                    ast_counter += 1

            # Build unified polyglot symbol index across Python, TS/JS, Go, and Rust
            py_symbol_index: dict[str, list[SymbolLocation]] = {}
            for rel_path, source in py_files:
                if is_test_path(rel_path):
                    continue
                for sym in self._ast_checker.extract_symbols(source, rel_path):
                    py_symbol_index.setdefault(sym.name, []).append(sym)

            sym_signals = self._multilang_verifier.verify_required_symbols(
                ledger.obligations,
                multilang_files,
                existing_symbols=py_symbol_index,
            )
            for sig in sym_signals:
                satisficing_signals.append(sig)
                if sig.obligation_id:
                    violated_obl_ids.add(sig.obligation_id)

        # 5. Audit summary and diff comments for rationalization phrases.
        if summary_text:
            satisficing_signals.extend(
                self._satisficing_detector.audit_text(summary_text, location="summary")
            )
        if diff_text:
            added_lines = "\n".join(
                ln[1:]
                for ln in diff_text.splitlines()
                if ln.startswith("+") and not ln.startswith("+++")
            )
            if added_lines:
                satisficing_signals.extend(
                    self._satisficing_detector.audit_text(added_lines, location="diff")
                )

        # 6. Optional deterministic shell check (e.g. pytest).
        if run_command and repo_root is not None:
            proc = subprocess.run(
                run_command,
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            cmd_str = " ".join(run_command)
            if proc.returncode != 0:
                satisficing_signals.append(
                    SatisficingSignal(
                        signal_id="SIG-CMD-001",
                        category=SatisficingCategory.WEAKENED_CHECK,
                        severity=ObligationSeverity.MUST,
                        location="command",
                        matched_text=cmd_str,
                        explanation=(
                            f"Verification command `{cmd_str}` exited with code {proc.returncode}."
                        ),
                        obligation_id=None,
                    )
                )

        # 7. Detect silent omissions across all blocking obligations.
        omission_signals = self._satisficing_detector.detect_silent_omissions(
            ledger,
            validated_evidence,
            auto_verified_ids=auto_verified_obl_ids,
            violated_ids=violated_obl_ids,
        )
        satisficing_signals.extend(omission_signals)

        # 8. Compute obligation statuses and counts.
        passing_evidence_ids = {ev.obligation_id for ev in validated_evidence if ev.passed}
        failed_evidence_ids = {ev.obligation_id for ev in validated_evidence if not ev.passed}

        updated_statuses: dict[str, ObligationStatus] = {}
        for obl in ledger.obligations:
            if obl.status == ObligationStatus.WAIVED_BY_HUMAN:
                updated_statuses[obl.id] = ObligationStatus.WAIVED_BY_HUMAN
            elif obl.id in violated_obl_ids:
                updated_statuses[obl.id] = ObligationStatus.VIOLATED
            elif obl.id in auto_verified_obl_ids or obl.id in passing_evidence_ids:
                updated_statuses[obl.id] = ObligationStatus.VERIFIED
            elif obl.id in failed_evidence_ids:
                updated_statuses[obl.id] = ObligationStatus.VIOLATED
            elif obl.severity == ObligationSeverity.FORBIDDEN and obl.pack_id is None:
                # Non-pattern FORBIDDEN obligations without violations require explicit evidence or stay PENDING
                updated_statuses[obl.id] = ObligationStatus.PENDING
            else:
                updated_statuses[obl.id] = ObligationStatus.PENDING

        obligations_total = len(ledger.obligations)
        obligations_must_total = sum(1 for o in ledger.obligations if o.is_blocking)
        obligations_verified = sum(
            1
            for o in ledger.obligations
            if updated_statuses[o.id]
            in (ObligationStatus.VERIFIED, ObligationStatus.WAIVED_BY_HUMAN)
        )
        obligations_violated = sum(
            1 for o in ledger.obligations if updated_statuses[o.id] == ObligationStatus.VIOLATED
        )
        obligations_missing = sum(
            1
            for o in ledger.obligations
            if o.is_blocking and updated_statuses[o.id] == ObligationStatus.PENDING
        )

        blocking_signals = [
            s
            for s in satisficing_signals
            if s.severity in (ObligationSeverity.MUST, ObligationSeverity.FORBIDDEN)
        ]

        verdict: Literal["PASS", "BLOCK"] = (
            "PASS"
            if (
                obligations_violated == 0
                and obligations_missing == 0
                and len(pack_violations) == 0
                and len(blocking_signals) == 0
            )
            else "BLOCK"
        )

        now = utc_now()
        cert_seed = f"{ledger.ledger_id}:{ledger.source_hash}:{verdict}:{now.isoformat()}"
        certificate_id = f"cert-{_sha256_text(cert_seed)[:12]}"

        draft_cert = ProofCertificate(
            certificate_id=certificate_id,
            ledger_id=ledger.ledger_id,
            verdict=verdict,
            obligations_total=obligations_total,
            obligations_must_total=obligations_must_total,
            obligations_verified=obligations_verified,
            obligations_violated=obligations_violated,
            obligations_missing=obligations_missing,
            satisficing_signals=satisficing_signals,
            pack_violations=pack_violations,
            evidence=validated_evidence,
            certificate_hash="",
            markdown_report="",
            generated_at=now,
        )
        cert_hash = compute_certificate_hash(draft_cert, ledger.source_hash)
        markdown = self._render_markdown_report(
            ledger=ledger,
            certificate=draft_cert.model_copy(update={"certificate_hash": cert_hash}),
            statuses=updated_statuses,
        )
        return draft_cert.model_copy(
            update={"certificate_hash": cert_hash, "markdown_report": markdown}
        )

    def _render_markdown_report(
        self,
        *,
        ledger: Ledger,
        certificate: ProofCertificate,
        statuses: dict[str, ObligationStatus],
    ) -> str:
        badge = "PASS" if certificate.verdict == "PASS" else "BLOCK"
        lines: list[str] = [
            f"## SpecLedger Proof Certificate — `{badge}`",
            "",
            f"- **Ledger:** `{ledger.ledger_id}` ({ledger.title})",
            f"- **Certificate ID:** `{certificate.certificate_id}`",
            f"- **SHA-256 Digest:** `{certificate.certificate_hash}`",
            f"- **Active Packs:** {', '.join(f'`{p}`' for p in ledger.active_packs) or '_none_'}",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Total Obligations | {certificate.obligations_total} |",
            f"| Mandatory (MUST / FORBIDDEN) | {certificate.obligations_must_total} |",
            f"| Verified | {certificate.obligations_verified} |",
            f"| Violated | {certificate.obligations_violated} |",
            f"| Missing Evidence | {certificate.obligations_missing} |",
            f"| Satisficing Signals | {len(certificate.satisficing_signals)} |",
            f"| Pack Violations | {len(certificate.pack_violations)} |",
            "",
            "### Obligation Ledger",
            "",
            "| ID | Severity | Kind | Status | Requirement |",
            "| --- | --- | --- | --- | --- |",
        ]
        for obl in ledger.obligations:
            st = statuses.get(obl.id, obl.status).value
            safe_title = obl.title.replace("|", "\\|")
            lines.append(
                f"| `{obl.id}` | `{obl.severity.value}` | `{obl.kind.value}` | `{st}` | {safe_title} |"
            )

        if certificate.pack_violations:
            lines.extend(["", "### Obligation Pack Violations", ""])
            for v in certificate.pack_violations:
                lines.append(
                    f"- **`{v.pack_id}/{v.rule_id}`** at `{v.file_path}:{v.line}` — {v.message} (`{v.matched_text}`)"
                )

        if certificate.satisficing_signals:
            lines.extend(["", "### Specification Satisficing Signals", ""])
            for s in certificate.satisficing_signals:
                obl_ref = f" [{s.obligation_id}]" if s.obligation_id else ""
                lines.append(
                    f"- **`{s.category.value}`**{obl_ref} at `{s.location}` — {s.explanation} (`{s.matched_text}`)"
                )

        if certificate.verdict == "BLOCK":
            remediation_lines = format_remediation_lines(certificate)
            if remediation_lines:
                lines.extend(["", "### Actionable Remediation Steps", ""])
                for rem in remediation_lines:
                    lines.append(f"- {rem}")

        return "\n".join(lines) + "\n"
