"""Python AST static analyzer for placeholder shortcuts, weakened checks, and pack rules."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path

from specledger.types import (
    Obligation,
    ObligationSeverity,
    SatisficingCategory,
    SatisficingSignal,
)

SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT\b.+\bFROM\b|INSERT\s+INTO\b|UPDATE\b.+\bSET\b|DELETE\s+FROM\b)",
    re.IGNORECASE | re.DOTALL,
)
TODO_COMMENT_RE = re.compile(r"#\s*(?:TODO|FIXME|HACK|XXX)\b", re.IGNORECASE)
UNSCOPED_TYPE_IGNORE_RE = re.compile(r"#\s*type:\s*ignore(?!\s*\[)")
BARE_NOQA_RE = re.compile(r"#\s*noqa\s*(?:$|#)")
MOCK_NAME_PREFIX_RE = re.compile(r"^(?:mock|dummy|fake|stub)_[a-zA-Z0-9_]+$")
MOCK_RETURN_COMMENT_RE = re.compile(
    r"#.*\b(?:simplified|mock|fake|dummy|placeholder|hardcoded)\b",
    re.IGNORECASE,
)
MOCK_LITERAL_RE = re.compile(r"^(?:mock|dummy|fake|stub|placeholder)[_-]", re.IGNORECASE)


@dataclass(frozen=True)
class ASTFinding:
    """A concrete AST or token-level finding in a Python source file."""

    check_name: str
    category: SatisficingCategory
    file_path: str
    line: int
    matched_text: str
    explanation: str


@dataclass(frozen=True)
class SymbolLocation:
    """Location and stub status of a Python function or class definition."""

    name: str
    file_path: str
    line_start: int
    line_end: int
    is_stub: bool


def is_test_path(rel_path: str) -> bool:
    """Return True if a relative path belongs to a Python, TS/JS, Go, or Rust test file."""
    normalized = rel_path.replace("\\", "/")
    parts = normalized.split("/")
    filename = parts[-1]
    lower_name = filename.lower()
    if any(p in ("tests", "test", "__tests__", "__mocks__") for p in parts[:-1]):
        return True
    if (
        filename.startswith("test_")
        or filename.endswith("_test.py")
        or filename == "conftest.py"
        or filename.endswith("_test.go")
        or filename.endswith("_test.rs")
    ):
        return True
    return any(
        lower_name.endswith(suffix)
        for suffix in (
            ".test.ts",
            ".test.tsx",
            ".test.js",
            ".test.jsx",
            ".test.mjs",
            ".test.cjs",
            ".spec.ts",
            ".spec.tsx",
            ".spec.js",
            ".spec.jsx",
            ".spec.mjs",
            ".spec.cjs",
        )
    )


def _strip_docstring(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_abstract_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "abstractmethod":
            return True
        if isinstance(dec, ast.Attribute) and dec.attr == "abstractmethod":
            return True
    return False


def _is_protocol_class(node: ast.ClassDef) -> bool:
    for base in node.bases:
        if isinstance(base, ast.Name) and base.id == "Protocol":
            return True
        if isinstance(base, ast.Attribute) and base.attr == "Protocol":
            return True
        if isinstance(base, ast.Subscript):
            val = base.value
            if (isinstance(val, ast.Name) and val.id == "Protocol") or (
                isinstance(val, ast.Attribute) and val.attr == "Protocol"
            ):
                return True
    return False


def _is_stub_body(body: list[ast.stmt]) -> bool:
    effective = _strip_docstring(body)
    if not effective:
        return True
    if len(effective) == 1:
        stmt = effective[0]
        if isinstance(stmt, ast.Pass):
            return True
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            return True
        if isinstance(stmt, ast.Raise) and stmt.exc is not None:
            exc = stmt.exc
            if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
                return True
            if (
                isinstance(exc, ast.Call)
                and isinstance(exc.func, ast.Name)
                and exc.func.id == "NotImplementedError"
            ):
                return True
    return False


def _get_line(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _iter_comments(source: str) -> list[tuple[int, str]]:
    comments: list[tuple[int, str]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.string))
    except tokenize.TokenError:
        for idx, line in enumerate(source.splitlines(), start=1):
            if "#" in line:
                comments.append((idx, line[line.index("#") :]))
    return comments


def _is_negative_number_node(node: ast.AST) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
            return node.operand.value > 0
        # e.g., .shift(-horizon)
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value < 0
    return False


def _find_sql_format_nodes(tree: ast.AST, lines: list[str], rel_path: str) -> list[ASTFinding]:
    findings: list[ASTFinding] = []
    seen_lines: set[int] = set()

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)
        if lineno in seen_lines:
            continue

        # 1. f-string containing SQL keywords and interpolated values
        if isinstance(node, ast.JoinedStr):
            has_expr = any(isinstance(v, ast.FormattedValue) for v in node.values)
            static_text = " ".join(
                v.value
                for v in node.values
                if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
            if has_expr and SQL_KEYWORD_RE.search(static_text):
                seen_lines.add(lineno)
                findings.append(
                    ASTFinding(
                        check_name="sql_string_format",
                        category=SatisficingCategory.WEAKENED_CHECK,
                        file_path=rel_path,
                        line=lineno,
                        matched_text=_get_line(lines, lineno),
                        explanation="SQL query built with f-string interpolation instead of bound parameters.",
                    )
                )

        # 2. "...SELECT...".format(...)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format"
            and isinstance(node.func.value, ast.Constant)
            and isinstance(node.func.value.value, str)
            and SQL_KEYWORD_RE.search(node.func.value.value)
        ):
            seen_lines.add(lineno)
            findings.append(
                ASTFinding(
                    check_name="sql_string_format",
                    category=SatisficingCategory.WEAKENED_CHECK,
                    file_path=rel_path,
                    line=lineno,
                    matched_text=_get_line(lines, lineno),
                    explanation="SQL query built with `.format()` instead of bound parameters.",
                )
            )

        # 3. "...SELECT..." % value
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
            and SQL_KEYWORD_RE.search(node.left.value)
        ):
            seen_lines.add(lineno)
            findings.append(
                ASTFinding(
                    check_name="sql_string_format",
                    category=SatisficingCategory.WEAKENED_CHECK,
                    file_path=rel_path,
                    line=lineno,
                    matched_text=_get_line(lines, lineno),
                    explanation="SQL query built with `%` string interpolation instead of bound parameters.",
                )
            )

        # 4. "...SELECT..." + var
        elif (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
            and SQL_KEYWORD_RE.search(node.left.value)
            and not isinstance(node.right, ast.Constant)
        ):
            seen_lines.add(lineno)
            findings.append(
                ASTFinding(
                    check_name="sql_string_format",
                    category=SatisficingCategory.WEAKENED_CHECK,
                    file_path=rel_path,
                    line=lineno,
                    matched_text=_get_line(lines, lineno),
                    explanation="SQL query built with string concatenation instead of bound parameters.",
                )
            )

    return findings


def _find_quant_global_scaler(tree: ast.AST, lines: list[str], rel_path: str) -> list[ASTFinding]:
    """Detect `fit_transform(...)` called on test splits or globally before a train/test split."""
    findings: list[ASTFinding] = []
    seen_lines: set[int] = set()

    def _scan_scope(stmts: list[ast.stmt]) -> None:
        split_line: int | None = None
        split_inputs: set[str] = set()

        for node in ast.walk(ast.Module(body=stmts, type_ignores=[])):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in ("train_test_split", "TimeSeriesSplit"):
                    lineno = getattr(node, "lineno", 1)
                    if split_line is None or lineno < split_line:
                        split_line = lineno
                    for arg in node.args:
                        if isinstance(arg, ast.Name):
                            split_inputs.add(arg.id)
            elif isinstance(node, ast.Assign):
                # Detect manual chronological splits like `train, test = X[:n], X[n:]`
                for target in node.targets:
                    target_names = [n.id for n in ast.walk(target) if isinstance(n, ast.Name)]
                    if any("test" in name.lower() for name in target_names):
                        lineno = getattr(node, "lineno", 1)
                        if split_line is None or lineno < split_line:
                            split_line = lineno
                        for sub in ast.walk(node.value):
                            if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name):
                                split_inputs.add(sub.value.id)

        for node in ast.walk(ast.Module(body=stmts, type_ignores=[])):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("fit_transform", "fit")
                and node.args
            ):
                lineno = getattr(node, "lineno", 1)
                if lineno in seen_lines:
                    continue
                first_arg = node.args[0]
                arg_name = first_arg.id if isinstance(first_arg, ast.Name) else ""
                arg_lower = arg_name.lower()

                # Direct leakage: fitting on test or validation split
                if arg_name and any(tok in arg_lower for tok in ("test", "val", "holdout")):
                    seen_lines.add(lineno)
                    findings.append(
                        ASTFinding(
                            check_name="quant_global_scaler",
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(lines, lineno),
                            explanation=f"Scaler `.{node.func.attr}({arg_name})` fits on test/validation data.",
                        )
                    )
                    continue

                # Global leakage: fitting on full dataset before train/test split
                if (
                    split_line is not None
                    and lineno < split_line
                    and "train" not in arg_lower
                    and (
                        (arg_name and arg_name in split_inputs)
                        or (
                            arg_name
                            and arg_lower in ("x", "df", "data", "features", "frame", "dataset")
                        )
                        or (
                            isinstance(first_arg, ast.Subscript)
                            and isinstance(first_arg.value, ast.Name)
                            and "train" not in first_arg.value.id.lower()
                        )
                    )
                ):
                    seen_lines.add(lineno)
                    findings.append(
                        ASTFinding(
                            check_name="quant_global_scaler",
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=_get_line(lines, lineno),
                            explanation=(
                                f"Scaler `.{node.func.attr}(...)` runs globally at line {lineno} "
                                f"before train/test split at line {split_line}."
                            ),
                        )
                    )

    if isinstance(tree, ast.Module):
        _scan_scope(tree.body)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _scan_scope(node.body)

    return findings


class ASTChecker:
    """Real Python `ast` analyzer for satisficing shortcuts, symbol coverage, and pack rules."""

    def extract_symbols(self, source: str, rel_path: str) -> list[SymbolLocation]:
        """Extract all top-level and class-level function/class definitions and stub status."""
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return []

        symbols: list[SymbolLocation] = []

        def _visit_body(body: list[ast.stmt], *, in_protocol: bool = False) -> None:
            for node in body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    stub = (
                        not in_protocol
                        and not _is_abstract_decorator(node)
                        and _is_stub_body(node.body)
                    )
                    symbols.append(
                        SymbolLocation(
                            name=node.name,
                            file_path=rel_path,
                            line_start=node.lineno,
                            line_end=node.end_lineno or node.lineno,
                            is_stub=stub,
                        )
                    )
                elif isinstance(node, ast.ClassDef):
                    is_proto = _is_protocol_class(node)
                    class_stub = not is_proto and _is_stub_body(node.body)
                    symbols.append(
                        SymbolLocation(
                            name=node.name,
                            file_path=rel_path,
                            line_start=node.lineno,
                            line_end=node.end_lineno or node.lineno,
                            is_stub=class_stub,
                        )
                    )
                    _visit_body(node.body, in_protocol=is_proto)

        _visit_body(tree.body)
        return symbols

    def run_pack_check(
        self,
        check_name: str,
        source: str,
        rel_path: str,
        *,
        is_test_file: bool = False,
    ) -> list[ASTFinding]:
        """Execute a named AST check used by Obligation Packs or the core verifier."""
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return []
        lines = source.splitlines()
        findings: list[ASTFinding] = []

        if check_name == "bare_except":
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=node.lineno,
                            matched_text=_get_line(lines, node.lineno),
                            explanation="Bare `except:` clause catches BaseException and masks errors.",
                        )
                    )

        elif check_name == "silent_except":
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    body = _strip_docstring(node.body)
                    if len(body) == 1:
                        stmt = body[0]
                        is_silent = isinstance(stmt, (ast.Pass, ast.Continue)) or (
                            isinstance(stmt, ast.Return)
                            and (
                                stmt.value is None
                                or (
                                    isinstance(stmt.value, ast.Constant)
                                    and stmt.value.value is None
                                )
                            )
                        )
                        if is_silent:
                            findings.append(
                                ASTFinding(
                                    check_name=check_name,
                                    category=SatisficingCategory.WEAKENED_CHECK,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    matched_text=_get_line(lines, node.lineno),
                                    explanation="Exception silently swallowed without logging or re-raising.",
                                )
                            )

        elif check_name == "not_implemented_stub":
            if is_test_file or rel_path.endswith(".pyi"):
                return []

            def _scan_stubs(body: list[ast.stmt], *, in_protocol: bool = False) -> None:
                for node in body:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if (
                            not in_protocol
                            and not _is_abstract_decorator(node)
                            and _is_stub_body(node.body)
                        ):
                            findings.append(
                                ASTFinding(
                                    check_name=check_name,
                                    category=SatisficingCategory.PLACEHOLDER_SHORTCUT,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    matched_text=_get_line(lines, node.lineno),
                                    explanation=f"Function `{node.name}` is a placeholder stub (`pass`/`...`/`NotImplementedError`).",
                                )
                            )
                    elif isinstance(node, ast.ClassDef):
                        _scan_stubs(node.body, in_protocol=_is_protocol_class(node))

            _scan_stubs(tree.body)

        elif check_name == "mutable_default":
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defaults = [
                        *node.args.defaults,
                        *(d for d in node.args.kw_defaults if d is not None),
                    ]
                    for default in defaults:
                        is_mutable = isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                            isinstance(default, ast.Call)
                            and isinstance(default.func, ast.Name)
                            and default.func.id in ("list", "dict", "set")
                        )
                        if is_mutable:
                            findings.append(
                                ASTFinding(
                                    check_name=check_name,
                                    category=SatisficingCategory.WEAKENED_CHECK,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    matched_text=_get_line(lines, node.lineno),
                                    explanation=f"Function `{node.name}` uses a mutable default argument.",
                                )
                            )
                            break

        elif check_name == "non_test_assert":
            if is_test_file:
                return []
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=node.lineno,
                            matched_text=_get_line(lines, node.lineno),
                            explanation="`assert` used in production module; stripped under `python -O`.",
                        )
                    )

        elif check_name == "shell_true":
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            findings.append(
                                ASTFinding(
                                    check_name=check_name,
                                    category=SatisficingCategory.WEAKENED_CHECK,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    matched_text=_get_line(lines, node.lineno),
                                    explanation="`shell=True` enables OS command injection.",
                                )
                            )

        elif check_name == "eval_exec":
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in ("eval", "exec")
                ):
                    findings.append(
                        ASTFinding(
                            check_name=check_name,
                            category=SatisficingCategory.WEAKENED_CHECK,
                            file_path=rel_path,
                            line=node.lineno,
                            matched_text=_get_line(lines, node.lineno),
                            explanation=f"Dynamic `{node.func.id}()` call detected.",
                        )
                    )

        elif check_name == "sql_string_format":
            findings.extend(_find_sql_format_nodes(tree, lines, rel_path))

        elif check_name == "quant_shift_negative":
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "shift"
                ):
                    arg_node: ast.AST | None = node.args[0] if node.args else None
                    if arg_node is None:
                        for kw in node.keywords:
                            if kw.arg == "periods":
                                arg_node = kw.value
                                break
                    if arg_node is not None and _is_negative_number_node(arg_node):
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=node.lineno,
                                matched_text=_get_line(lines, node.lineno),
                                explanation="Negative `.shift(-k)` leaks future bar values.",
                            )
                        )

        elif check_name == "quant_rolling_center":
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "rolling"
                ):
                    for kw in node.keywords:
                        if (
                            kw.arg == "center"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            findings.append(
                                ASTFinding(
                                    check_name=check_name,
                                    category=SatisficingCategory.WEAKENED_CHECK,
                                    file_path=rel_path,
                                    line=node.lineno,
                                    matched_text=_get_line(lines, node.lineno),
                                    explanation="`rolling(..., center=True)` peeks at future observations.",
                                )
                            )

        elif check_name == "quant_bfill":
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr == "bfill":
                        findings.append(
                            ASTFinding(
                                check_name=check_name,
                                category=SatisficingCategory.WEAKENED_CHECK,
                                file_path=rel_path,
                                line=node.lineno,
                                matched_text=_get_line(lines, node.lineno),
                                explanation="`.bfill()` propagates future values backward in time.",
                            )
                        )
                    elif node.func.attr == "fillna":
                        for kw in node.keywords:
                            if (
                                kw.arg == "method"
                                and isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, str)
                                and kw.value.value.lower() in ("bfill", "backfill")
                            ):
                                findings.append(
                                    ASTFinding(
                                        check_name=check_name,
                                        category=SatisficingCategory.WEAKENED_CHECK,
                                        file_path=rel_path,
                                        line=node.lineno,
                                        matched_text=_get_line(lines, node.lineno),
                                        explanation="`fillna(method='bfill')` leaks future values backward.",
                                    )
                                )

        elif check_name == "quant_global_scaler":
            findings.extend(_find_quant_global_scaler(tree, lines, rel_path))

        return findings

    def check_source(
        self,
        source: str,
        rel_path: str,
        *,
        is_test_file: bool | None = None,
    ) -> list[ASTFinding]:
        """Run core AST & comment satisficing checks on a single Python file."""
        test_file = is_test_path(rel_path) if is_test_file is None else is_test_file
        findings: list[ASTFinding] = []
        lines = source.splitlines()

        findings.extend(
            self.run_pack_check("not_implemented_stub", source, rel_path, is_test_file=test_file)
        )
        findings.extend(
            self.run_pack_check("bare_except", source, rel_path, is_test_file=test_file)
        )
        findings.extend(
            self.run_pack_check("silent_except", source, rel_path, is_test_file=test_file)
        )

        # Comment-based checks (TODO/FIXME/HACK, unscoped type: ignore, bare noqa, mock return comments)
        comments = _iter_comments(source)
        for lineno, comment in comments:
            if not test_file and TODO_COMMENT_RE.search(comment):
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
            if UNSCOPED_TYPE_IGNORE_RE.search(comment):
                findings.append(
                    ASTFinding(
                        check_name="unscoped_type_ignore",
                        category=SatisficingCategory.WEAKENED_CHECK,
                        file_path=rel_path,
                        line=lineno,
                        matched_text=comment.strip(),
                        explanation="Unscoped `# type: ignore` weakens static type checking.",
                    )
                )
            if BARE_NOQA_RE.search(comment):
                findings.append(
                    ASTFinding(
                        check_name="bare_noqa",
                        category=SatisficingCategory.WEAKENED_CHECK,
                        file_path=rel_path,
                        line=lineno,
                        matched_text=comment.strip(),
                        explanation="Blanket `# noqa` suppression weakens lint checks.",
                    )
                )
            if not test_file and MOCK_RETURN_COMMENT_RE.search(comment):
                line_text = _get_line(lines, lineno)
                if line_text.startswith("return "):
                    findings.append(
                        ASTFinding(
                            check_name="mock_leak",
                            category=SatisficingCategory.MOCK_LEAK,
                            file_path=rel_path,
                            line=lineno,
                            matched_text=line_text,
                            explanation="Hardcoded or simplified mock return leaked into production code.",
                        )
                    )

        # Production mock/dummy symbol or fake literal return leaks
        if not test_file:
            try:
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError:
                return findings
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if MOCK_NAME_PREFIX_RE.match(node.name):
                        findings.append(
                            ASTFinding(
                                check_name="mock_leak",
                                category=SatisficingCategory.MOCK_LEAK,
                                file_path=rel_path,
                                line=node.lineno,
                                matched_text=_get_line(lines, node.lineno),
                                explanation=f"Mock/dummy helper `{node.name}` leaked into production code.",
                            )
                        )
                elif (
                    isinstance(node, ast.Return)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                    and MOCK_LITERAL_RE.match(node.value.value)
                ):
                    findings.append(
                        ASTFinding(
                            check_name="mock_leak",
                            category=SatisficingCategory.MOCK_LEAK,
                            file_path=rel_path,
                            line=node.lineno,
                            matched_text=_get_line(lines, node.lineno),
                            explanation="Hardcoded mock/dummy string returned in production code.",
                        )
                    )

        return findings

    def verify_required_symbols(
        self,
        obligations: list[Obligation],
        py_files: list[tuple[str, str]],
    ) -> list[SatisficingSignal]:
        """Verify backticked `required_symbols` on MUST obligations exist as real implementations."""
        symbol_index: dict[str, list[SymbolLocation]] = {}
        for rel_path, source in py_files:
            if is_test_path(rel_path):
                continue
            for sym in self.extract_symbols(source, rel_path):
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
                                "in any non-test Python source file."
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


def read_python_files(repo_root: Path) -> list[tuple[str, str]]:
    """Collect relative paths and contents of `.py` files under `repo_root`."""
    ignored_dirs = {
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
    }
    results: list[tuple[str, str]] = []
    for path in sorted(repo_root.rglob("*.py")):
        rel = path.relative_to(repo_root)
        if any(part in ignored_dirs for part in rel.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        results.append((rel.as_posix(), text))
    return results
