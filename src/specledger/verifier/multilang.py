"""Zero-dependency, comment- and string-aware structural verifiers for TS/JS, Go, and Rust."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from specledger.types import (
    Obligation,
    ObligationSeverity,
    SatisficingCategory,
    SatisficingSignal,
)
from specledger.verifier.ast_checker import ASTFinding, SymbolLocation, is_test_path

SupportedLanguage = Literal["python", "typescript", "javascript", "go", "rust"]

TS_EXTENSIONS = frozenset({".ts", ".tsx"})
JS_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs"})
TS_JS_EXTENSIONS = TS_EXTENSIONS | JS_EXTENSIONS
GO_EXTENSIONS = frozenset({".go"})
RUST_EXTENSIONS = frozenset({".rs"})
MULTILANG_EXTENSIONS = TS_JS_EXTENSIONS | GO_EXTENSIONS | RUST_EXTENSIONS

_IGNORED_DIRS = frozenset(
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

_TODO_COMMENT_RE = re.compile(
    r"^(?://(?!/)|/\*)\s*(?:\*\s*)?(?:TODO|FIXME|HACK|XXX)\b",
    re.IGNORECASE,
)
_SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT\b.+\bFROM\b|INSERT\s+INTO\b|UPDATE\b.+\bSET\b|DELETE\s+FROM\b)",
    re.IGNORECASE | re.DOTALL,
)

# TypeScript / JavaScript patterns
_TS_IGNORE_RE = re.compile(r"@ts-ignore\b")
_TS_NOCHECK_RE = re.compile(r"@ts-nocheck\b")
_TS_AS_ANY_RE = re.compile(r"\bas\s+any\b")
_TS_COLON_ANY_RE = re.compile(r":\s*any\b")
_TS_GENERIC_ANY_RE = re.compile(r"[<,]\s*any\s*(?=[>,|&\]])")
_TS_NOT_IMPL_THROW_RE = re.compile(
    r"""\bthrow\s+new\s+Error\s*\(\s*["'`](?:[^"'`]*\b(?:not\s+implemented|unimplemented|todo)\b[^"'`]*)["'`]""",
    re.IGNORECASE,
)
_TS_DANGEROUS_HTML_RE = re.compile(r"\bdangerouslySetInnerHTML\b")
_TS_INNER_HTML_RE = re.compile(r"\binnerHTML\s*(?:\+?=)")
_TS_EVAL_RE = re.compile(r"(?<!\.)\beval\s*\(")
_TS_NEW_FUNCTION_RE = re.compile(r"\bnew\s+Function\s*\(")
_TS_REJECT_UNAUTH_RE = re.compile(r"\brejectUnauthorized\s*:\s*false\b")
_TS_CONSOLE_LOG_RE = re.compile(r"\bconsole\.log\s*\(")
_NEXT_PUBLIC_SECRET_RE = re.compile(
    r"\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|PRIVATE|API_SECRET|AUTH_TOKEN|ACCESS_TOKEN|PASSWORD|PASSWD|SERVICE_ROLE|DATABASE_URL|DB_PASS)[A-Z0-9_]*\b"
)
_NEXT_UNVALIDATED_REDIRECT_RE = re.compile(
    r"(?:\b(?:NextResponse\.redirect|res\.redirect|response\.redirect|redirect)\s*\([^)\n]*"
    r"(?:searchParams|req\.query|req\.params|query\.|params\.|nextUrl\.searchParams|url\.searchParams)"
    r"|\bwindow\.location(?:\.href)?\s*=\s*[^;\n]*(?:searchParams|location\.search|query|params))"
)
_TS_CATCH_RE = re.compile(r"\bcatch\b")
_TS_CONTROL_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "with", "return", "else", "try", "do", "constructor"}
)

# Go patterns
_GO_PANIC_STUB_RE = re.compile(
    r"""\bpanic\s*\(\s*["'`](?:[^"'`]*\b(?:not\s+implemented|unimplemented|todo)\b[^"'`]*)["'`]\s*\)""",
    re.IGNORECASE,
)
_GO_NOLINT_RE = re.compile(r"//\s*nolint\b")
_GO_INSECURE_TLS_RE = re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")
_GO_SPRINTF_SQL_RE = re.compile(
    r"""\bfmt\.Sprintf\s*\(\s*(?:"[^"]*\b(?:SELECT\b.+?\bFROM|INSERT\s+INTO|UPDATE\b.+?\bSET|DELETE\s+FROM)\b[^"]*"|`[^`]*\b(?:SELECT\b.+?\bFROM|INSERT\s+INTO|UPDATE\b.+?\bSET|DELETE\s+FROM)\b[^`]*`)""",
    re.IGNORECASE | re.DOTALL,
)
_GO_CONCAT_SQL_RE = re.compile(
    r"""(?:"[^"]*\b(?:SELECT\b.+?\bFROM|INSERT\s+INTO|UPDATE\b.+?\bSET|DELETE\s+FROM)\b[^"]*"|`[^`]*\b(?:SELECT\b.+?\bFROM|INSERT\s+INTO|UPDATE\b.+?\bSET|DELETE\s+FROM)\b[^`]*`)\s*\+\s*[A-Za-z_]""",
    re.IGNORECASE,
)
_GO_IGNORED_CALL_RE = re.compile(
    r"^\s*_\s*=\s*[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\s*\("
)
_GO_IGNORED_MULTI_ERR_RE = re.compile(
    r"^\s*[A-Za-z0-9_]+(?:\s*,\s*[A-Za-z0-9_]+)*\s*,\s*_\s*:?=\s*[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\s*\("
)
_GO_IGNORED_BOTH_RE = re.compile(
    r"^\s*_\s*,\s*_\s*:?=\s*[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\s*\("
)

# Rust patterns
_RUST_TODO_MACRO_RE = re.compile(r"\btodo!\s*[(\[{]")
_RUST_UNIMPLEMENTED_MACRO_RE = re.compile(r"\bunimplemented!\s*[(\[{]")
_RUST_UNWRAP_EXPECT_RE = re.compile(r"\.(?:unwrap|expect)\s*\(")
_RUST_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_RUST_ALLOW_WARNINGS_RE = re.compile(
    r"#!?\[\s*allow\s*\([^)]*\b(?:warnings|clippy::all)\b[^)]*\)\s*\]"
)
_RUST_SAFETY_COMMENT_RE = re.compile(r"//\s*SAFETY\s*:|/\*\s*SAFETY\s*:", re.IGNORECASE)
_RUST_CHAR_LITERAL_RE = re.compile(
    r"'(?:[^'\\\n]|\\(?:[nrt0'\"\\]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}))'"
)
_RUST_CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")


@dataclass(frozen=True)
class MaskedSource:
    """Line-preserving masked representations of a source file."""

    raw: str
    lines: list[str]
    code_only: str  # Comments AND string literal contents replaced with spaces (newlines kept)
    code_no_comments: str  # Comments replaced with spaces, strings preserved (newlines kept)
    comments: list[tuple[int, str]]  # (1-indexed line_no, raw comment text)


def detect_language(rel_path: str) -> SupportedLanguage | None:
    """Detect supported programming language from a relative file path."""
    suffix = Path(rel_path).suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix in TS_EXTENSIONS:
        return "typescript"
    if suffix in JS_EXTENSIONS:
        return "javascript"
    if suffix in GO_EXTENSIONS:
        return "go"
    if suffix in RUST_EXTENSIONS:
        return "rust"
    return None


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _get_line(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _find_matching_brace(code_only: str, open_brace_idx: int) -> int | None:
    """Find the index of the `}` matching `{` at `open_brace_idx` inside `code_only`."""
    if open_brace_idx < 0 or open_brace_idx >= len(code_only) or code_only[open_brace_idx] != "{":
        return None
    depth = 0
    for idx in range(open_brace_idx, len(code_only)):
        ch = code_only[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return None


def mask_source(source: str, language: SupportedLanguage) -> MaskedSource:
    """Produce line-preserving comment- and string-masked views for TS/JS, Go, or Rust."""
    n = len(source)
    code_only = list(source)
    code_no_comments = list(source)
    comments: list[tuple[int, str]] = []

    i = 0
    line_no = 1
    is_rust = language == "rust"
    is_go = language == "go"
    is_ts_js = language in ("typescript", "javascript")

    # Track nested template literal `${...}` brace depths for TS/JS
    template_brace_stack: list[int] = []

    while i < n:
        ch = source[i]

        # Track line numbers
        if ch == "\n":
            line_no += 1
            i += 1
            continue

        # Resume TS/JS template literal when closing `}` matches a `${`
        if is_ts_js and ch == "}" and template_brace_stack and template_brace_stack[-1] == 0:
            template_brace_stack.pop()
            # Consume remainder of template literal until next `${` or closing `` ` ``
            i += 1
            while i < n:
                tch = source[i]
                if tch == "\n":
                    line_no += 1
                    i += 1
                elif tch == "\\" and i + 1 < n:
                    code_only[i] = " "
                    if source[i + 1] != "\n":
                        code_only[i + 1] = " "
                    else:
                        line_no += 1
                    i += 2
                elif tch == "$" and i + 1 < n and source[i + 1] == "{":
                    template_brace_stack.append(0)
                    i += 2
                    break
                elif tch == "`":
                    i += 1
                    break
                else:
                    code_only[i] = " "
                    i += 1
            continue

        if is_ts_js and template_brace_stack:
            if ch == "{":
                template_brace_stack[-1] += 1
            elif ch == "}":
                template_brace_stack[-1] -= 1

        # Line comment: `// ...`
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            start = i
            start_line = line_no
            while i < n and source[i] != "\n":
                code_only[i] = " "
                code_no_comments[i] = " "
                i += 1
            comments.append((start_line, source[start:i]))
            continue

        # Block comment: `/* ... */` (nested in Rust)
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            start = i
            start_line = line_no
            depth = 1
            code_only[i] = " "
            code_no_comments[i] = " "
            code_only[i + 1] = " "
            code_no_comments[i + 1] = " "
            i += 2
            while i < n and depth > 0:
                if source[i] == "\n":
                    line_no += 1
                    i += 1
                elif is_rust and source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    code_only[i] = " "
                    code_no_comments[i] = " "
                    code_only[i + 1] = " "
                    code_no_comments[i + 1] = " "
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    code_only[i] = " "
                    code_no_comments[i] = " "
                    code_only[i + 1] = " "
                    code_no_comments[i + 1] = " "
                    i += 2
                else:
                    code_only[i] = " "
                    code_no_comments[i] = " "
                    i += 1
            comments.append((start_line, source[start:i]))
            continue

        # Rust raw strings: r"...", r#"..."#, br#"..."#
        if is_rust and (
            (ch == "r" and i + 1 < n and source[i + 1] in ('"', "#"))
            or (ch == "b" and i + 2 < n and source[i + 1] == "r" and source[i + 2] in ('"', "#"))
        ):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                j += 1  # keep opening quote
                closing = '"' + ("#" * hashes)
                while j < n:
                    if source.startswith(closing, j):
                        j += len(closing)
                        break
                    if source[j] == "\n":
                        line_no += 1
                    else:
                        code_only[j] = " "
                    j += 1
                i = j
                continue

        # Double-quoted string (TS/JS, Go, Rust)
        if ch == '"':
            i += 1
            while i < n:
                sch = source[i]
                if sch == "\n":
                    line_no += 1
                    i += 1
                elif sch == "\\" and i + 1 < n:
                    code_only[i] = " "
                    if source[i + 1] != "\n":
                        code_only[i + 1] = " "
                    else:
                        line_no += 1
                    i += 2
                elif sch == '"':
                    i += 1
                    break
                else:
                    code_only[i] = " "
                    i += 1
            continue

        # Backtick raw string (Go) or template literal (TS/JS)
        if ch == "`" and (is_go or is_ts_js):
            i += 1
            while i < n:
                bch = source[i]
                if bch == "\n":
                    line_no += 1
                    i += 1
                elif is_ts_js and bch == "\\" and i + 1 < n:
                    code_only[i] = " "
                    if source[i + 1] != "\n":
                        code_only[i + 1] = " "
                    else:
                        line_no += 1
                    i += 2
                elif is_ts_js and bch == "$" and i + 1 < n and source[i + 1] == "{":
                    template_brace_stack.append(0)
                    i += 2
                    break
                elif bch == "`":
                    i += 1
                    break
                else:
                    code_only[i] = " "
                    i += 1
            continue

        # Single-quoted strings (TS/JS), runes (Go), or char literals vs lifetimes (Rust)
        if ch == "'":
            if is_rust:
                m_char = _RUST_CHAR_LITERAL_RE.match(source, i)
                if m_char:
                    for k in range(i + 1, m_char.end() - 1):
                        code_only[k] = " "
                    i = m_char.end()
                    continue
                # Lifetime like `'a` or `'static`: leave untouched as code
                i += 1
                continue
            i += 1
            while i < n:
                sch = source[i]
                if sch == "\n":
                    line_no += 1
                    i += 1
                    break
                if sch == "\\" and i + 1 < n:
                    code_only[i] = " "
                    if source[i + 1] != "\n":
                        code_only[i + 1] = " "
                    else:
                        line_no += 1
                    i += 2
                elif sch == "'":
                    i += 1
                    break
                else:
                    code_only[i] = " "
                    i += 1
            continue

        i += 1

    return MaskedSource(
        raw=source,
        lines=source.splitlines(),
        code_only="".join(code_only),
        code_no_comments="".join(code_no_comments),
        comments=comments,
    )


def _rust_cfg_test_lines(masked: MaskedSource) -> set[int]:
    """Return 1-indexed line numbers inside `#[cfg(test)]` modules or functions."""
    test_lines: set[int] = set()
    code = masked.code_only
    for m in _RUST_CFG_TEST_RE.finditer(code):
        start_line = _line_of_offset(code, m.start())
        # Scan ahead from `#[cfg(test)]` to the first `{` belonging to the annotated item
        brace_idx = code.find("{", m.end())
        semi_idx = code.find(";", m.end())
        if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
            # Single-line item like `#[cfg(test)] mod tests;`
            test_lines.add(start_line)
            continue
        close_idx = _find_matching_brace(code, brace_idx)
        if close_idx is None:
            close_idx = len(code) - 1
        end_line = _line_of_offset(code, close_idx)
        test_lines.update(range(start_line, end_line + 1))
    return test_lines


def _is_ts_body_stub(body_code_only: str, body_no_comments: str) -> bool:
    """Return True if a TS/JS function body is empty or only throws Not implemented."""
    stripped = body_code_only.strip()
    if not stripped:
        return True
    if _TS_NOT_IMPL_THROW_RE.search(body_no_comments):
        # Single-statement stub body
        stmts = [s.strip() for s in body_no_comments.split(";") if s.strip()]
        if len(stmts) <= 1:
            return True
    return False


def _is_go_body_stub(body_code_only: str, body_no_comments: str) -> bool:
    stripped = body_code_only.strip()
    if not stripped:
        return True
    if _GO_PANIC_STUB_RE.search(body_no_comments):
        non_empty = [ln.strip() for ln in body_no_comments.splitlines() if ln.strip()]
        if len(non_empty) <= 1:
            return True
    return False


def _is_rust_body_stub(body_code_only: str) -> bool:
    stripped = body_code_only.strip()
    if not stripped:
        return True
    cleaned = stripped.rstrip(";").strip()
    return bool(
        re.fullmatch(r"(?:todo|unimplemented)!\s*(?:\([^)]*\)|\[[^\]]*\]|\{[^}]*\})", cleaned)
    )


def _extract_ts_js_symbols(masked: MaskedSource, rel_path: str) -> list[SymbolLocation]:
    """Extract function, arrow/const function, class, interface, and type symbols in TS/JS."""
    code = masked.code_only
    no_comments = masked.code_no_comments
    symbols: list[SymbolLocation] = []
    seen: set[tuple[str, int]] = set()

    def _add(name: str, start_off: int, end_off: int, *, is_stub: bool) -> None:
        line_start = _line_of_offset(code, start_off)
        if name in _TS_CONTROL_KEYWORDS or (name, line_start) in seen:
            return
        seen.add((name, line_start))
        line_end = _line_of_offset(code, end_off)
        symbols.append(
            SymbolLocation(
                name=name,
                file_path=rel_path,
                line_start=line_start,
                line_end=max(line_start, line_end),
                is_stub=is_stub,
            )
        )

    # 1. `function foo(...) { ... }` (including export / default / async)
    fn_re = re.compile(
        r"\b(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>{]*>)?\s*\("
    )
    for m in fn_re.finditer(code):
        name = m.group(1)
        # Skip `declare function ...;`
        prefix = code[max(0, m.start() - 16) : m.start()]
        if re.search(r"\bdeclare\s+$", prefix):
            continue
        brace_idx = code.find("{", m.end())
        semi_idx = code.find(";", m.end())
        if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
            # Overload signature without body; ignore
            continue
        close_idx = _find_matching_brace(code, brace_idx)
        if close_idx is None:
            continue
        stub = _is_ts_body_stub(
            code[brace_idx + 1 : close_idx],
            no_comments[brace_idx + 1 : close_idx],
        )
        _add(name, m.start(), close_idx, is_stub=stub)

    # 2. `const foo = (...) => { ... }` / `const foo = (...) => expr` / `const foo = function(...) { ... }`
    var_fn_re = re.compile(
        r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(?:async\s+)?(?:<[^>\n]*>\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=>"
    )
    for m in var_fn_re.finditer(code):
        name = m.group(1)
        tail_idx = m.end()
        while tail_idx < len(code) and code[tail_idx].isspace():
            tail_idx += 1
        if tail_idx < len(code) and code[tail_idx] == "{":
            close_idx = _find_matching_brace(code, tail_idx)
            if close_idx is None:
                continue
            stub = _is_ts_body_stub(
                code[tail_idx + 1 : close_idx],
                no_comments[tail_idx + 1 : close_idx],
            )
            _add(name, m.start(), close_idx, is_stub=stub)
        else:
            # Concise expression arrow: `export const add = (a, b) => a + b;`
            end_nl = code.find("\n", tail_idx)
            end_off = end_nl if end_nl != -1 else len(code) - 1
            _add(name, m.start(), end_off, is_stub=False)

    var_expr_fn_re = re.compile(
        r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]+)?=\s*(?:async\s+)?function\s*\("
    )
    for m in var_expr_fn_re.finditer(code):
        name = m.group(1)
        brace_idx = code.find("{", m.end())
        if brace_idx == -1:
            continue
        close_idx = _find_matching_brace(code, brace_idx)
        if close_idx is None:
            continue
        stub = _is_ts_body_stub(
            code[brace_idx + 1 : close_idx],
            no_comments[brace_idx + 1 : close_idx],
        )
        _add(name, m.start(), close_idx, is_stub=stub)

    # 3. `class Foo { ... }`
    class_re = re.compile(
        r"\b(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
    )
    for m in class_re.finditer(code):
        name = m.group(1)
        is_abstract = "abstract " in m.group(0)
        brace_idx = code.find("{", m.end())
        if brace_idx == -1:
            continue
        close_idx = _find_matching_brace(code, brace_idx)
        if close_idx is None:
            continue
        class_body = code[brace_idx + 1 : close_idx]
        _add(name, m.start(), close_idx, is_stub=(not is_abstract and not class_body.strip()))

    # 4. `interface Foo { ... }`
    iface_re = re.compile(r"\b(?:export\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
    for m in iface_re.finditer(code):
        name = m.group(1)
        brace_idx = code.find("{", m.end())
        end_off = m.end()
        if brace_idx != -1:
            close_idx = _find_matching_brace(code, brace_idx)
            if close_idx is not None:
                end_off = close_idx
        _add(name, m.start(), end_off, is_stub=False)

    # 5. `type Foo = ...`
    type_re = re.compile(r"\b(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>=]*>)?\s*=")
    for m in type_re.finditer(code):
        name = m.group(1)
        semi = code.find(";", m.end())
        nl = code.find("\n", m.end())
        end_off = semi if semi != -1 else (nl if nl != -1 else len(code) - 1)
        _add(name, m.start(), end_off, is_stub=False)

    return symbols


def _extract_go_symbols(masked: MaskedSource, rel_path: str) -> list[SymbolLocation]:
    """Extract Go functions, methods, structs, and interfaces."""
    code = masked.code_only
    no_comments = masked.code_no_comments
    symbols: list[SymbolLocation] = []
    seen: set[tuple[str, int]] = set()

    # `func Foo(...)` or `func (r *T) Foo(...)`
    func_re = re.compile(
        r"(?m)^\s*func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\("
    )
    for m in func_re.finditer(code):
        name = m.group(1)
        brace_idx = code.find("{", m.end())
        if brace_idx == -1:
            continue
        close_idx = _find_matching_brace(code, brace_idx)
        if close_idx is None:
            continue
        line_start = _line_of_offset(code, m.start())
        if (name, line_start) in seen:
            continue
        seen.add((name, line_start))
        stub = _is_go_body_stub(
            code[brace_idx + 1 : close_idx],
            no_comments[brace_idx + 1 : close_idx],
        )
        symbols.append(
            SymbolLocation(
                name=name,
                file_path=rel_path,
                line_start=line_start,
                line_end=_line_of_offset(code, close_idx),
                is_stub=stub,
            )
        )

    # `type Foo struct/interface/...`
    type_re = re.compile(
        r"(?m)^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s+(?:struct|interface|[A-Za-z_*\[])"
    )
    for m in type_re.finditer(code):
        name = m.group(1)
        line_start = _line_of_offset(code, m.start())
        if (name, line_start) in seen:
            continue
        seen.add((name, line_start))
        end_off = m.end()
        nl = code.find("\n", m.start())
        brace_idx = code.find("{", m.end())
        if brace_idx != -1 and (nl == -1 or brace_idx < nl):
            close_idx = _find_matching_brace(code, brace_idx)
            if close_idx is not None:
                end_off = close_idx
        symbols.append(
            SymbolLocation(
                name=name,
                file_path=rel_path,
                line_start=line_start,
                line_end=_line_of_offset(code, end_off),
                is_stub=False,
            )
        )

    return symbols


def _extract_rust_symbols(masked: MaskedSource, rel_path: str) -> list[SymbolLocation]:
    """Extract Rust functions, structs, enums, traits, and type aliases outside `#[cfg(test)]`."""
    code = masked.code_only
    cfg_test_lines = _rust_cfg_test_lines(masked)
    symbols: list[SymbolLocation] = []
    seen: set[tuple[str, int]] = set()

    # Functions: `[pub[(...)]] [const] [async] [unsafe] [extern "..."] fn foo`
    fn_re = re.compile(
        r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{;(]*>)?\s*\("
    )
    for m in fn_re.finditer(code):
        name = m.group(1)
        line_start = _line_of_offset(code, m.start())
        if line_start in cfg_test_lines or (name, line_start) in seen:
            continue
        brace_idx = code.find("{", m.end())
        semi_idx = code.find(";", m.end())
        if brace_idx == -1 or (semi_idx != -1 and semi_idx < brace_idx):
            # Trait method declaration without default body (`fn handle(&self);`)
            continue
        close_idx = _find_matching_brace(code, brace_idx)
        if close_idx is None:
            continue
        seen.add((name, line_start))
        stub = _is_rust_body_stub(code[brace_idx + 1 : close_idx])
        symbols.append(
            SymbolLocation(
                name=name,
                file_path=rel_path,
                line_start=line_start,
                line_end=_line_of_offset(code, close_idx),
                is_stub=stub,
            )
        )

    # Struct / Enum / Trait / Type declarations
    decl_re = re.compile(
        r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    for m in decl_re.finditer(code):
        name = m.group(1)
        line_start = _line_of_offset(code, m.start())
        if line_start in cfg_test_lines or (name, line_start) in seen:
            continue
        seen.add((name, line_start))
        brace_idx = code.find("{", m.end())
        semi_idx = code.find(";", m.end())
        end_off = m.end()
        if brace_idx != -1 and (semi_idx == -1 or brace_idx < semi_idx):
            close_idx = _find_matching_brace(code, brace_idx)
            if close_idx is not None:
                end_off = close_idx
        elif semi_idx != -1:
            end_off = semi_idx
        symbols.append(
            SymbolLocation(
                name=name,
                file_path=rel_path,
                line_start=line_start,
                line_end=_line_of_offset(code, end_off),
                is_stub=False,
            )
        )

    return symbols


def _find_ts_empty_catches(masked: MaskedSource, rel_path: str) -> list[ASTFinding]:
    """Detect empty `catch {}` or `catch (e) {}` blocks (ignoring comments/whitespace)."""
    findings: list[ASTFinding] = []
    code = masked.code_only
    for m in _TS_CATCH_RE.finditer(code):
        idx = m.end()
        n = len(code)
        while idx < n and code[idx].isspace():
            idx += 1
        if idx < n and code[idx] == "(":
            # Skip balanced `(...)` binding
            depth = 1
            idx += 1
            while idx < n and depth > 0:
                if code[idx] == "(":
                    depth += 1
                elif code[idx] == ")":
                    depth -= 1
                idx += 1
            while idx < n and code[idx].isspace():
                idx += 1
        if idx < n and code[idx] == "{":
            close_idx = _find_matching_brace(code, idx)
            if close_idx is not None and not code[idx + 1 : close_idx].strip():
                lineno = _line_of_offset(code, m.start())
                findings.append(
                    ASTFinding(
                        check_name="ts_empty_catch",
                        category=SatisficingCategory.WEAKENED_CHECK,
                        file_path=rel_path,
                        line=lineno,
                        matched_text=_get_line(masked.lines, lineno),
                        explanation="Empty `catch` block silently swallows errors without handling or rethrowing.",
                    )
                )
    return findings


def _find_ts_stubs(masked: MaskedSource, rel_path: str) -> list[ASTFinding]:
    """Detect `throw new Error('Not implemented')` and empty production function bodies."""
    findings: list[ASTFinding] = []
    seen_lines: set[int] = set()

    for m in _TS_NOT_IMPL_THROW_RE.finditer(masked.code_no_comments):
        if masked.code_only[m.start()] == " ":
            continue
        lineno = _line_of_offset(masked.code_no_comments, m.start())
        if lineno in seen_lines:
            continue
        seen_lines.add(lineno)
        findings.append(
            ASTFinding(
                check_name="ts_not_implemented_stub",
                category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                file_path=rel_path,
                line=lineno,
                matched_text=_get_line(masked.lines, lineno),
                explanation="Placeholder `throw new Error('Not implemented')` stub in production code.",
            )
        )

    for sym in _extract_ts_js_symbols(masked, rel_path):
        if sym.is_stub and sym.line_start not in seen_lines:
            # Avoid double-reporting if a throw inside the body was already flagged
            if any(sym.line_start <= ln <= sym.line_end for ln in seen_lines):
                continue
            seen_lines.add(sym.line_start)
            findings.append(
                ASTFinding(
                    check_name="ts_not_implemented_stub",
                    category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                    file_path=rel_path,
                    line=sym.line_start,
                    matched_text=_get_line(masked.lines, sym.line_start),
                    explanation=f"Symbol `{sym.name}` is implemented only as an empty placeholder stub.",
                )
            )
    return findings


def _find_go_ignored_errors(masked: MaskedSource, rel_path: str) -> list[ASTFinding]:
    """Detect ignored function/error returns (`_ = fn(...)`, `res, _ := fn(...)`) in Go."""
    findings: list[ASTFinding] = []
    for lineno, line in enumerate(masked.code_only.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("for ") or " range " in line:
            continue
        if (
            _GO_IGNORED_CALL_RE.match(line)
            or _GO_IGNORED_MULTI_ERR_RE.match(line)
            or _GO_IGNORED_BOTH_RE.match(line)
        ):
            findings.append(
                ASTFinding(
                    check_name="go_ignored_error",
                    category=SatisficingCategory.WEAKENED_CHECK,
                    file_path=rel_path,
                    line=lineno,
                    matched_text=_get_line(masked.lines, lineno),
                    explanation="Return value / error discarded via blank identifier `_` without checking.",
                )
            )
    return findings


def _has_rust_safety_comment(masked: MaskedSource, unsafe_line: int) -> bool:
    """Return True if a `// SAFETY:` comment appears on `unsafe_line` or immediately above it."""
    if 1 <= unsafe_line <= len(masked.lines) and _RUST_SAFETY_COMMENT_RE.search(
        masked.lines[unsafe_line - 1]
    ):
        return True
    # Walk backwards across contiguous comments/blank lines/attributes immediately above `unsafe {`
    ln = unsafe_line - 1
    while ln >= 1:
        raw_line = masked.lines[ln - 1].strip()
        if not raw_line:
            ln -= 1
            continue
        if _RUST_SAFETY_COMMENT_RE.search(raw_line):
            return True
        if raw_line.startswith(("//", "/*", "*", "#[")):
            ln -= 1
            continue
        break
    return False


class MultiLangVerifier:
    """Zero-dependency structural verifier for TypeScript/JS, Go, and Rust."""

    def extract_symbols(
        self,
        source: str,
        rel_path: str,
        *,
        language: SupportedLanguage | None = None,
    ) -> list[SymbolLocation]:
        """Extract declared symbols and stub status from a TS/JS, Go, or Rust file."""
        lang = language or detect_language(rel_path)
        if lang in ("typescript", "javascript"):
            return _extract_ts_js_symbols(mask_source(source, lang), rel_path)
        if lang == "go":
            return _extract_go_symbols(mask_source(source, lang), rel_path)
        if lang == "rust":
            return _extract_rust_symbols(mask_source(source, lang), rel_path)
        return []

    def run_pack_check(
        self,
        check_name: str,
        source: str,
        rel_path: str,
        *,
        is_test_file: bool = False,
        language: SupportedLanguage | None = None,
    ) -> list[ASTFinding]:
        """Execute a named structural check for TypeScript/JS, Go, or Rust."""
        lang = language or detect_language(rel_path)
        if lang is None or lang == "python":
            return []

        masked = mask_source(source, lang)
        findings: list[ASTFinding] = []

        # --- TypeScript / JavaScript / React / Next.js checks ---
        if lang in ("typescript", "javascript"):
            if check_name == "ts_ignore":
                if is_test_file:
                    return []
                for lineno, comment in masked.comments:
                    if _TS_IGNORE_RE.search(comment):
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=_get_line(masked.lines, lineno),
                                explanation="`@ts-ignore` suppresses TypeScript type checking without fixing the error.",
                            )
                        )
            elif check_name == "ts_nocheck":
                if is_test_file:
                    return []
                for lineno, comment in masked.comments:
                    if _TS_NOCHECK_RE.search(comment):
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=_get_line(masked.lines, lineno),
                                explanation="`@ts-nocheck` disables TypeScript type checking for the entire file.",
                            )
                        )
            elif check_name == "ts_any_bypass":
                if is_test_file:
                    return []
                seen_lines: set[int] = set()
                for regex in (_TS_AS_ANY_RE, _TS_COLON_ANY_RE, _TS_GENERIC_ANY_RE):
                    for m in regex.finditer(masked.code_only):
                        lineno = _line_of_offset(masked.code_only, m.start())
                        if lineno in seen_lines:
                            continue
                        seen_lines.add(lineno)
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=_get_line(masked.lines, lineno),
                                explanation="Type-safety bypass (`any` / `as any`) weakens TypeScript guarantees.",
                            )
                        )
            elif check_name == "ts_empty_catch":
                if is_test_file:
                    return []
                findings.extend(_find_ts_empty_catches(masked, rel_path))
            elif check_name == "ts_not_implemented_stub":
                if is_test_file:
                    return []
                findings.extend(_find_ts_stubs(masked, rel_path))
            elif check_name == "ts_console_log":
                if is_test_file:
                    return []
                for m in _TS_CONSOLE_LOG_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`console.log(...)` debug leak in production code.",
                        )
                    )
            elif check_name == "ts_dangerously_set_inner_html":
                if is_test_file:
                    return []
                for m in _TS_DANGEROUS_HTML_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`dangerouslySetInnerHTML` exposes React components to XSS.",
                        )
                    )
            elif check_name == "ts_inner_html":
                if is_test_file:
                    return []
                for m in _TS_INNER_HTML_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="Direct `innerHTML` assignment exposes the DOM to XSS.",
                        )
                    )
            elif check_name == "ts_eval_function":
                if is_test_file:
                    return []
                seen_eval: set[int] = set()
                for regex, label in (
                    (_TS_EVAL_RE, "eval()"),
                    (_TS_NEW_FUNCTION_RE, "new Function()"),
                ):
                    for m in regex.finditer(masked.code_only):
                        lineno = _line_of_offset(masked.code_only, m.start())
                        if lineno in seen_eval:
                            continue
                        seen_eval.add(lineno)
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=_get_line(masked.lines, lineno),
                                explanation=f"Dynamic `{label}` execution detected.",
                            )
                        )
            elif check_name == "ts_reject_unauthorized_false":
                if is_test_file:
                    return []
                for m in _TS_REJECT_UNAUTH_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`rejectUnauthorized: false` disables TLS certificate validation.",
                        )
                    )
            elif check_name == "nextjs_public_secret":
                if is_test_file:
                    return []
                seen_sec: set[int] = set()
                for m in _NEXT_PUBLIC_SECRET_RE.finditer(masked.code_no_comments):
                    lineno = _line_of_offset(masked.code_no_comments, m.start())
                    if lineno in seen_sec:
                        continue
                    seen_sec.add(lineno)
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation=(
                                f"Sensitive environment variable `{m.group(0)}` uses `NEXT_PUBLIC_` "
                                "prefix and will be exposed to client bundles."
                            ),
                        )
                    )
            elif check_name == "nextjs_unvalidated_redirect":
                if is_test_file:
                    return []
                for m in _NEXT_UNVALIDATED_REDIRECT_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="Unvalidated redirect uses user-controlled query/params directly.",
                        )
                    )

        # --- Go checks ---
        elif lang == "go":
            if check_name == "go_ignored_error":
                if is_test_file:
                    return []
                findings.extend(_find_go_ignored_errors(masked, rel_path))
            elif check_name == "go_panic_stub":
                if is_test_file:
                    return []
                for m in _GO_PANIC_STUB_RE.finditer(masked.code_no_comments):
                    if masked.code_only[m.start()] == " ":
                        continue
                    lineno = _line_of_offset(masked.code_no_comments, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="Placeholder `panic('not implemented' / 'TODO')` stub in Go code.",
                        )
                    )
            elif check_name == "go_nolint":
                if is_test_file:
                    return []
                for lineno, comment in masked.comments:
                    if _GO_NOLINT_RE.search(comment):
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=_get_line(masked.lines, lineno),
                                explanation="`//nolint` directive suppresses static linter checks.",
                            )
                        )
            elif check_name == "go_insecure_tls":
                if is_test_file:
                    return []
                for m in _GO_INSECURE_TLS_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`InsecureSkipVerify: true` disables TLS certificate verification.",
                        )
                    )
            elif check_name == "go_sql_injection":
                if is_test_file:
                    return []
                seen_sql: set[int] = set()
                for m in _GO_SPRINTF_SQL_RE.finditer(masked.code_no_comments):
                    if masked.code_only[m.start()] == " ":
                        continue
                    lineno = _line_of_offset(masked.code_no_comments, m.start())
                    if lineno in seen_sql:
                        continue
                    seen_sql.add(lineno)
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="SQL query built with `fmt.Sprintf` or string concatenation instead of bound parameters.",
                        )
                    )
                for m in _GO_CONCAT_SQL_RE.finditer(masked.code_no_comments):
                    if "+" not in masked.code_only[m.start() : m.end()]:
                        continue
                    lineno = _line_of_offset(masked.code_no_comments, m.start())
                    if lineno in seen_sql:
                        continue
                    seen_sql.add(lineno)
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="SQL query built with `fmt.Sprintf` or string concatenation instead of bound parameters.",
                        )
                    )

        # --- Rust checks ---
        elif lang == "rust":
            cfg_test_lines = _rust_cfg_test_lines(masked)
            if check_name == "rust_todo_macro":
                if is_test_file:
                    return []
                for m in _RUST_TODO_MACRO_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    if lineno in cfg_test_lines:
                        continue
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`todo!()` placeholder macro left in production Rust code.",
                        )
                    )
            elif check_name == "rust_unimplemented_macro":
                if is_test_file:
                    return []
                for m in _RUST_UNIMPLEMENTED_MACRO_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    if lineno in cfg_test_lines:
                        continue
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`unimplemented!()` placeholder macro left in production Rust code.",
                        )
                    )
            elif check_name == "rust_prod_unwrap":
                if is_test_file:
                    return []
                for m in _RUST_UNWRAP_EXPECT_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    if lineno in cfg_test_lines:
                        continue
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`.unwrap()` / `.expect()` can panic at runtime in production Rust code.",
                        )
                    )
            elif check_name == "rust_undocumented_unsafe":
                if is_test_file:
                    return []
                for m in _RUST_UNSAFE_BLOCK_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    if lineno in cfg_test_lines:
                        continue
                    if not _has_rust_safety_comment(masked, lineno):
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=_get_line(masked.lines, lineno),
                                explanation="`unsafe { ... }` block lacks a `// SAFETY:` justification comment.",
                            )
                        )
            elif check_name == "rust_allow_warnings":
                if is_test_file:
                    return []
                for m in _RUST_ALLOW_WARNINGS_RE.finditer(masked.code_only):
                    lineno = _line_of_offset(masked.code_only, m.start())
                    if lineno in cfg_test_lines:
                        continue
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(masked.lines, lineno),
                            explanation="`#[allow(warnings)]` suppresses compiler/clippy warnings wholesale.",
                        )
                    )

        return findings

    def check_source(
        self,
        source: str,
        rel_path: str,
        *,
        is_test_file: bool | None = None,
    ) -> list[ASTFinding]:
        """Run core structural & comment satisficing checks on a TS/JS, Go, or Rust file."""
        lang = detect_language(rel_path)
        if lang is None or lang == "python":
            return []
        test_file = is_test_path(rel_path) if is_test_file is None else is_test_file
        masked = mask_source(source, lang)
        findings: list[ASTFinding] = []

        if lang in ("typescript", "javascript"):
            for check_name in (
                "ts_not_implemented_stub",
                "ts_empty_catch",
                "ts_ignore",
                "ts_nocheck",
                "ts_any_bypass",
                "ts_dangerously_set_inner_html",
                "ts_inner_html",
                "ts_eval_function",
                "ts_reject_unauthorized_false",
            ):
                findings.extend(
                    self.run_pack_check(
                        check_name,
                        source,
                        rel_path,
                        is_test_file=test_file,
                        language=lang,
                    )
                )
            if not test_file:
                for lineno, comment in masked.comments:
                    if _TODO_COMMENT_RE.search(comment):
                        findings.append(
                            ASTFinding(
                                check_name="todo_shortcut",
                                category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=comment.strip(),
                                explanation="Unresolved TODO/FIXME/HACK shortcut marker in production code.",
                            )
                        )

        elif lang == "go":
            for check_name in (
                "go_panic_stub",
                "go_ignored_error",
                "go_nolint",
                "go_insecure_tls",
                "go_sql_injection",
            ):
                findings.extend(
                    self.run_pack_check(
                        check_name,
                        source,
                        rel_path,
                        is_test_file=test_file,
                        language=lang,
                    )
                )
            if not test_file:
                for lineno, comment in masked.comments:
                    if _TODO_COMMENT_RE.search(comment):
                        findings.append(
                            ASTFinding(
                                check_name="todo_shortcut",
                                category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=comment.strip(),
                                explanation="Unresolved TODO/FIXME/HACK shortcut marker in production code.",
                            )
                        )

        elif lang == "rust":
            cfg_test_lines = _rust_cfg_test_lines(masked)
            for check_name in (
                "rust_todo_macro",
                "rust_unimplemented_macro",
                "rust_prod_unwrap",
                "rust_undocumented_unsafe",
                "rust_allow_warnings",
            ):
                findings.extend(
                    self.run_pack_check(
                        check_name,
                        source,
                        rel_path,
                        is_test_file=test_file,
                        language=lang,
                    )
                )
            if not test_file:
                for lineno, comment in masked.comments:
                    if lineno in cfg_test_lines:
                        continue
                    if _TODO_COMMENT_RE.search(comment):
                        findings.append(
                            ASTFinding(
                                check_name="todo_shortcut",
                                category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                                file_path=rel_path,
                                line=lineno,
                                matched_text=comment.strip(),
                                explanation="Unresolved TODO/FIXME/HACK shortcut marker in production code.",
                            )
                        )

        return findings

    def verify_required_symbols(
        self,
        obligations: list[Obligation],
        source_files: list[tuple[str, str]],
        *,
        existing_symbols: dict[str, list[SymbolLocation]] | None = None,
    ) -> list[SatisficingSignal]:
        """Verify backticked `required_symbols` exist as non-stub declarations across polyglot files."""
        symbol_index: dict[str, list[SymbolLocation]] = {
            k: list(v) for k, v in (existing_symbols or {}).items()
        }
        for rel_path, source in source_files:
            if is_test_path(rel_path):
                continue
            lang = detect_language(rel_path)
            if lang in ("typescript", "javascript", "go", "rust"):
                for sym in self.extract_symbols(source, rel_path, language=lang):
                    symbol_index.setdefault(sym.name, []).append(sym)

        signals: list[SatisficingSignal] = []
        counter = 1
        for obl in obligations:
            if obl.severity != ObligationSeverity.MUST or not obl.required_symbols:
                continue
            for sym_name in obl.required_symbols:
                matches = symbol_index.get(sym_name, [])
                if not matches:
                    signals.append(
                        SatisficingSignal(
                            signal_id=f"SIG-SYM-{counter:03d}",
                            category=SatisficingCategory.SILENT_OMISSION,
                            severity=ObligationSeverity.MUST,
                            location="repository",
                            matched_text=sym_name,
                            explanation=(
                                f"Required symbol `{sym_name}` for {obl.id} was not found "
                                "in any non-test source file."
                            ),
                            obligation_id=obl.id,
                        )
                    )
                    counter += 1
                elif all(m.is_stub for m in matches):
                    first = matches[0]
                    signals.append(
                        SatisficingSignal(
                            signal_id=f"SIG-SYM-{counter:03d}",
                            category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                            severity=ObligationSeverity.MUST,
                            location=f"{first.file_path}:{first.line_start}",
                            matched_text=sym_name,
                            explanation=(
                                f"Required symbol `{sym_name}` for {obl.id} is implemented "
                                "only as an empty placeholder stub."
                            ),
                            obligation_id=obl.id,
                        )
                    )
                    counter += 1
        return signals


def read_multilang_files(repo_root: Path) -> list[tuple[str, str]]:
    """Collect relative paths and contents of TS/JS, Go, and Rust files under `repo_root`."""
    results: list[tuple[str, str]] = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in MULTILANG_EXTENSIONS:
            continue
        rel = path.relative_to(repo_root)
        if any(part in _IGNORED_DIRS for part in rel.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        results.append((rel.as_posix(), text))
    return results
