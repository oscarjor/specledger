"""Comprehensive tests for multi-language verifiers (TS/JS, Go, Rust), 3 new packs, and remediation diagnostics."""

from __future__ import annotations

import json
from pathlib import Path

from specledger.cli import main as cli_main
from specledger.compiler import SpecCompiler
from specledger.hooks.runner import run_hook_check
from specledger.packs import ObligationPack, get_default_registry
from specledger.types import EvidenceItem, SatisficingCategory
from specledger.verifier.ast_checker import is_test_path
from specledger.verifier.evidence_engine import (
    EvidenceEngine,
    format_remediation_lines,
    get_remediation_hint,
    verify_certificate_integrity,
)
from specledger.verifier.multilang import MultiLangVerifier, detect_language, mask_source

ALL_EIGHT_PACKS = {
    "python-strict",
    "api-security",
    "sql-migrations",
    "quant-causality",
    "agent-hygiene",
    "typescript-strict",
    "react-nextjs-security",
    "rust-safe",
}


def test_all_eight_community_packs_auto_load_and_validate_schema() -> None:
    registry = get_default_registry()
    assert set(registry.pack_ids()) >= ALL_EIGHT_PACKS
    assert len(registry.pack_ids()) >= 8

    for pack_id in ALL_EIGHT_PACKS:
        pack = registry.get(pack_id)
        assert isinstance(pack, ObligationPack)
        assert len(pack.rules) >= 4
        for rule in pack.rules:
            assert rule.id
            assert rule.message
            if rule.check_type == "ast":
                assert rule.ast_check
            else:
                assert rule.pattern


def test_detect_language_and_is_test_path_across_polyglot_conventions() -> None:
    assert detect_language("src/app.py") == "python"
    assert detect_language("src/handler.ts") == "typescript"
    assert detect_language("src/Page.tsx") == "typescript"
    assert detect_language("src/util.js") == "javascript"
    assert detect_language("src/widget.jsx") == "javascript"
    assert detect_language("src/server.mjs") == "javascript"
    assert detect_language("pkg/auth/token.go") == "go"
    assert detect_language("crates/core/src/lib.rs") == "rust"
    assert detect_language("README.md") is None

    # Test files recognized across Python, TS/JS, Go, and Rust
    for test_file in (
        "tests/test_api.py",
        "src/api_test.py",
        "src/conftest.py",
        "src/auth.test.ts",
        "src/components/Button.spec.tsx",
        "src/utils.test.js",
        "src/utils.spec.jsx",
        "src/utils.test.mjs",
        "__tests__/handler.ts",
        "pkg/server/handler_test.go",
        "crates/core/tests/integration.rs",
        "crates/core/src/parser_test.rs",
    ):
        assert is_test_path(test_file) is True, f"Expected test path: {test_file}"

    # Production files NOT misclassified as tests
    for prod_file in (
        "src/auth.py",
        "src/auth.ts",
        "src/components/Checkout.tsx",
        "src/router.mjs",
        "pkg/server/handler.go",
        "crates/core/src/lib.rs",
    ):
        assert is_test_path(prod_file) is False, f"Expected prod path: {prod_file}"


def test_comment_and_string_awareness_prevents_false_positives() -> None:
    verifier = MultiLangVerifier()

    # TS/JS: forbidden patterns inside comments and strings MUST produce 0 findings
    clean_ts = """
/**
 * Never use eval( or dangerouslySetInnerHTML or as any or rejectUnauthorized: false.
 * Do not leave catch {} empty.
 */
export function describeRules(url: string): string {
  const doc = "Avoid eval(x), new Function('x'), innerHTML = 'y', and : any casts";
  const endpoint = `https://example.com/${url.trim()}`;
  return `${doc} -> ${endpoint}`;
}
"""
    assert verifier.check_source(clean_ts, "src/docs.ts") == []

    # Go: forbidden patterns inside comments, raw strings, type assertions, and range loops -> 0 findings
    clean_go = """
package service

import "fmt"

// Avoid InsecureSkipVerify: true, panic("not implemented"), and fmt.Sprintf("SELECT ...").
func FormatMessage(items []string, raw any) (string, error) {
	help := `Never run fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)`
	for _, item := range items {
		help = fmt.Sprintf("%s %s", help, item)
	}
	if s, ok := raw.(string); ok {
		return help + s, nil
	}
	return help, nil
}
"""
    assert verifier.check_source(clean_go, "pkg/service.go") == []

    # Rust: lifetimes `'a`, raw strings `r#"..."#`, comments, documented unsafe, and #[cfg(test)] -> 0 findings
    clean_rust = r"""
/// Never call `.unwrap()`, `todo!()`, or `unimplemented!()` in production code.
pub fn parse_header<'a>(input: &'a str) -> Result<&'a str, &'static str> {
    let note = r#"Avoid unsafe { ... } without a safety comment and #[allow(warnings)]"#;
    let _delim = '\'';
    if input.is_empty() || note.is_empty() {
        return Err("empty input");
    }
    Ok(input.trim())
}

pub fn read_first(slice: &[u8]) -> Option<u8> {
    if slice.is_empty() {
        return None;
    }
    // SAFETY: We just checked that `slice` is non-empty, so index 0 is in bounds.
    Some(unsafe { *slice.get_unchecked(0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_header() {
        let out = parse_header("  ok  ").unwrap();
        assert_eq!(out, "ok");
        let first = read_first(&[42]).expect("non-empty");
        assert_eq!(first, 42);
    }
}
"""
    assert verifier.check_source(clean_rust, "src/lib.rs") == []
    # Also ensure mask_source preserves line count identically
    masked = mask_source(clean_rust, "rust")
    assert len(masked.code_only.splitlines()) == len(clean_rust.splitlines())


def test_typescript_verifier_catches_all_shortcuts_and_skips_test_files() -> None:
    verifier = MultiLangVerifier()
    bad_ts = """// @ts-nocheck
// @ts-ignore
export function loadUser(id: any): string {
  // TODO: implement DB query
  throw new Error("Not implemented");
}

export async function renderProfile(raw: string, el: HTMLElement): Promise<void> {
  const casted = raw as any;
  el.innerHTML = casted;
  const _x = eval("1 + 1");
  const _fn = new Function("return 2");
  const _tls = { rejectUnauthorized: false };
  const _jsx = { dangerouslySetInnerHTML: { __html: raw } };
  try {
    console.log(_x, _fn, _tls, _jsx);
  } catch (err) {
  }
}
"""
    findings = verifier.check_source(bad_ts, "src/profile.ts")
    checks = {f.check_name for f in findings}
    assert {
        "ts_nocheck",
        "ts_ignore",
        "ts_any_bypass",
        "ts_not_implemented_stub",
        "ts_empty_catch",
        "ts_inner_html",
        "ts_eval_function",
        "ts_reject_unauthorized_false",
        "ts_dangerously_set_inner_html",
        "todo_shortcut",
    } <= checks

    # Same patterns inside a TS test file -> 0 false positives!
    assert verifier.check_source(bad_ts, "src/profile.test.ts") == []
    assert verifier.check_source(bad_ts, "src/profile.spec.tsx") == []


def test_go_verifier_catches_all_shortcuts_and_skips_test_files() -> None:
    verifier = MultiLangVerifier()
    bad_go = """package api

import (
	"crypto/tls"
	"fmt"
	"os"
)

//nolint
func FetchUser(id string) string {
	// TODO: parameterize query
	_ = os.Remove("/tmp/lock")
	data, _ := os.ReadFile("/tmp/cfg")
	_ = &tls.Config{InsecureSkipVerify: true}
	return fmt.Sprintf("SELECT * FROM users WHERE id = %s %s", id, string(data))
}

func PendingHandler() {
	panic("not implemented")
}
"""
    findings = verifier.check_source(bad_go, "pkg/api/handler.go")
    checks = {f.check_name for f in findings}
    assert {
        "go_nolint",
        "go_ignored_error",
        "go_insecure_tls",
        "go_sql_injection",
        "go_panic_stub",
        "todo_shortcut",
    } <= checks

    # Go test files produce 0 false positives
    assert verifier.check_source(bad_go, "pkg/api/handler_test.go") == []


def test_rust_verifier_catches_prod_issues_and_respects_cfg_test_and_safety() -> None:
    verifier = MultiLangVerifier()
    bad_rust = """#![allow(warnings)]

pub fn parse_id(raw: Option<&str>) -> String {
    // TODO: validate UUID format
    let val = raw.unwrap();
    val.to_string()
}

pub fn unimpl_step() {
    unimplemented!()
}

pub fn pending_step() {
    todo!()
}

pub fn raw_deref(ptr: *const u8) -> u8 {
    unsafe { *ptr }
}
"""
    findings = verifier.check_source(bad_rust, "src/parser.rs")
    checks = {f.check_name for f in findings}
    assert {
        "rust_allow_warnings",
        "rust_prod_unwrap",
        "rust_unimplemented_macro",
        "rust_todo_macro",
        "rust_undocumented_unsafe",
        "todo_shortcut",
    } <= checks

    # Integration tests under tests/** produce 0 false positives
    assert verifier.check_source(bad_rust, "tests/integration_parser.rs") == []

    # An earlier // SAFETY: comment does NOT excuse a second undocumented unsafe block
    two_unsafe = """pub fn mixed(slice: &[u8]) -> u8 {
    // SAFETY: slice length checked by caller
    let a = unsafe { *slice.get_unchecked(0) };
    let b = a.wrapping_add(1);
    let c = unsafe { *slice.get_unchecked(1) };
    b.wrapping_add(c)
}
"""
    unsafe_findings = verifier.run_pack_check("rust_undocumented_unsafe", two_unsafe, "src/m.rs")
    assert len(unsafe_findings) == 1
    assert unsafe_findings[0].line == 5


def test_pack_typescript_strict_positive_and_negative(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()
    ledger = compiler.compile_markdown("# TS Strict\n", packs=["typescript-strict"])

    bad_repo = tmp_path / "bad_ts"
    (bad_repo / "src").mkdir(parents=True)
    (bad_repo / "src" / "routes.ts").write_text(
        "// @ts-nocheck\n"
        "// @ts-ignore\n"
        "export function getAccount(id: any): string {\n"
        '  throw new Error("not implemented");\n'
        "}\n"
        "export function handle(x: string): void {\n"
        "  try {\n"
        "    console.log('debug', x);\n"
        "  } catch (e) {}\n"
        "}\n",
        encoding="utf-8",
    )
    bad_cert = engine.verify(ledger, repo_root=bad_repo)
    assert bad_cert.verdict == "BLOCK"
    rule_ids = {v.rule_id for v in bad_cert.pack_violations}
    assert {
        "ts-no-ts-ignore",
        "ts-no-ts-nocheck",
        "ts-no-any-bypass",
        "ts-no-empty-catch",
        "ts-no-stub-error",
        "ts-no-console-log",
    } <= rule_ids

    clean_repo = tmp_path / "clean_ts"
    (clean_repo / "src").mkdir(parents=True)
    (clean_repo / "src" / "routes.ts").write_text(
        "export function getAccount(id: string): string {\n"
        "  if (!id) {\n"
        '    throw new Error("id required");\n'
        "  }\n"
        "  return id.trim();\n"
        "}\n",
        encoding="utf-8",
    )
    # Test file with console.log and as any must NOT trigger false positives!
    (clean_repo / "src" / "routes.test.ts").write_text(
        "export function testGetAccount(): void {\n"
        "  const fixture = {} as any;\n"
        "  console.log(fixture);\n"
        "}\n",
        encoding="utf-8",
    )
    clean_cert = engine.verify(ledger, repo_root=clean_repo)
    assert clean_cert.verdict == "PASS"
    assert clean_cert.pack_violations == []
    assert clean_cert.satisficing_signals == []


def test_pack_react_nextjs_security_positive_and_negative(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()
    ledger = compiler.compile_markdown("# NextJS Sec\n", packs=["react-nextjs-security"])

    bad_repo = tmp_path / "bad_next"
    (bad_repo / "app").mkdir(parents=True)
    (bad_repo / "app" / "page.tsx").write_text(
        "const secret = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n"
        "export function unsafePage(req: Request, el: HTMLElement, html: string) {\n"
        "  el.innerHTML = html;\n"
        "  const _r = eval('2+2');\n"
        "  const _tls = { rejectUnauthorized: false };\n"
        "  NextResponse.redirect(req.nextUrl.searchParams.get('next') || '/');\n"
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
        "}\n",
        encoding="utf-8",
    )
    bad_cert = engine.verify(ledger, repo_root=bad_repo)
    assert bad_cert.verdict == "BLOCK"
    rule_ids = {v.rule_id for v in bad_cert.pack_violations}
    assert {
        "react-no-dangerously-set-inner-html",
        "dom-no-inner-html",
        "js-no-eval-function",
        "nextjs-no-public-secret",
        "nextjs-no-unvalidated-redirect",
        "js-no-tls-reject-unauthorized-false",
    } <= rule_ids

    clean_repo = tmp_path / "clean_next"
    (clean_repo / "app").mkdir(parents=True)
    (clean_repo / "app" / "page.tsx").write_text(
        "const apiBase = process.env.NEXT_PUBLIC_API_URL;\n"
        "export function SafeBanner({ title }: { title: string }) {\n"
        "  return <section data-api={apiBase}><h1>{title}</h1></section>;\n"
        "}\n",
        encoding="utf-8",
    )
    clean_cert = engine.verify(ledger, repo_root=clean_repo)
    assert clean_cert.verdict == "PASS"
    assert clean_cert.pack_violations == []


def test_pack_rust_safe_positive_and_negative(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()
    ledger = compiler.compile_markdown("# Rust Safe\n", packs=["rust-safe"])

    bad_repo = tmp_path / "bad_rs"
    (bad_repo / "src").mkdir(parents=True)
    (bad_repo / "src" / "lib.rs").write_text(
        "#[allow(warnings)]\n"
        "pub fn work(v: Option<i32>, ptr: *const i32) -> i32 {\n"
        "    let x = v.unwrap();\n"
        "    let y = unsafe { *ptr };\n"
        "    if x == 0 { todo!() }\n"
        "    if y == 0 { unimplemented!() }\n"
        "    x + y\n"
        "}\n",
        encoding="utf-8",
    )
    bad_cert = engine.verify(ledger, repo_root=bad_repo)
    assert bad_cert.verdict == "BLOCK"
    rule_ids = {v.rule_id for v in bad_cert.pack_violations}
    assert {
        "rust-no-todo-macro",
        "rust-no-unimplemented-macro",
        "rust-no-prod-unwrap",
        "rust-no-undocumented-unsafe",
        "rust-no-allow-warnings",
    } <= rule_ids

    clean_repo = tmp_path / "clean_rs"
    (clean_repo / "src").mkdir(parents=True)
    (clean_repo / "src" / "lib.rs").write_text(
        "pub fn work(v: Option<i32>) -> Result<i32, &'static str> {\n"
        '    let x = v.ok_or("missing value")?;\n'
        "    // SAFETY: Slice is non-empty literal with length 1.\n"
        "    let base = unsafe { *[1i32].get_unchecked(0) };\n"
        "    Ok(x + base)\n"
        "}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    use super::*;\n"
        "    #[test]\n"
        "    fn ok_path() {\n"
        "        assert_eq!(work(Some(5)).unwrap(), 6);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    clean_cert = engine.verify(ledger, repo_root=clean_repo)
    assert clean_cert.verdict == "PASS"
    assert clean_cert.pack_violations == []
    assert clean_cert.satisficing_signals == []


def test_polyglot_repo_verification_and_required_symbols_across_four_languages(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "polyglot"
    (repo / "py").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "go_svc").mkdir(parents=True)
    (repo / "rust_core").mkdir(parents=True)

    (repo / "py" / "scorer.py").write_text(
        "def compute_score(x: int) -> int:\n    return x * 10\n",
        encoding="utf-8",
    )
    (repo / "web" / "auth.ts").write_text(
        "export interface SessionConfig {\n  ttlSeconds: number;\n}\n"
        "export const verifySession = (token: string): boolean => token.length > 0;\n",
        encoding="utf-8",
    )
    (repo / "go_svc" / "store.go").write_text(
        "package store\n\n"
        "type UserStore struct{}\n\n"
        "func (s *UserStore) FindUser(id string) (string, error) {\n"
        "    return id, nil\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "rust_core" / "lib.rs").write_text(
        "pub struct RateLimiter {\n    pub limit: usize,\n}\n\n"
        "pub fn check_quota(count: usize, limit: usize) -> Result<bool, &'static str> {\n"
        "    if limit == 0 {\n"
        '        return Err("limit must be positive");\n'
        "    }\n"
        "    Ok(count <= limit)\n"
        "}\n",
        encoding="utf-8",
    )

    spec_md = (
        "# Polyglot Platform\n"
        "## Requirements\n"
        "- Implement `compute_score` that MUST compute numeric scores.\n"
        "- Export `verifySession` and interface `SessionConfig` that MUST validate session tokens.\n"
        "- Implement `FindUser` and struct `UserStore` that MUST look up users safely.\n"
        "- Implement `check_quota` and struct `RateLimiter` that MUST enforce positive limits.\n"
    )
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(
        spec_md,
        packs=["python-strict", "typescript-strict", "rust-safe"],
    )
    engine = EvidenceEngine()

    evidence = [
        EvidenceItem(
            obligation_id="OBL-001",
            file_path="py/scorer.py",
            line_start=1,
            line_end=2,
            symbol="compute_score",
            summary="Python score calculation",
        ),
        EvidenceItem(
            obligation_id="OBL-002",
            file_path="web/auth.ts",
            line_start=1,
            line_end=4,
            symbol="verifySession",
            summary="TS session verification and config",
        ),
        EvidenceItem(
            obligation_id="OBL-003",
            file_path="go_svc/store.go",
            line_start=3,
            line_end=7,
            symbol="FindUser",
            summary="Go UserStore lookup",
        ),
        EvidenceItem(
            obligation_id="OBL-004",
            file_path="rust_core/lib.rs",
            line_start=1,
            line_end=10,
            symbol="check_quota",
            summary="Rust RateLimiter quota enforcement",
        ),
    ]

    cert = engine.verify(
        ledger,
        repo_root=repo,
        summary_text="Implemented all four services across Python, TypeScript, Go, and Rust cleanly.",
        extra_evidence=evidence,
    )
    assert cert.verdict == "PASS"
    assert cert.pack_violations == []
    assert cert.satisficing_signals == []
    assert verify_certificate_integrity(cert, ledger) is True

    # Now add a missing required symbol across languages -> caught as SILENT_OMISSION
    missing_spec = (
        "# Missing Symbol Spec\n"
        "## Requirements\n"
        "- Implement `missing_rust_fn` that MUST handle retries.\n"
    )
    missing_ledger = compiler.compile_markdown(missing_spec)
    missing_cert = engine.verify(missing_ledger, repo_root=repo)
    assert missing_cert.verdict == "BLOCK"
    assert any(
        s.category == SatisficingCategory.SILENT_OMISSION and s.matched_text == "missing_rust_fn"
        for s in missing_cert.satisficing_signals
    )


def test_smarter_remediation_diagnostics_in_markdown_and_hooks(tmp_path: Path) -> None:
    repo = tmp_path / "rem_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text(
        "pub fn parse(v: Option<i32>) -> i32 {\n    v.unwrap()\n}\n",
        encoding="utf-8",
    )
    (repo / "src" / "app.py").write_text(
        "def load(x):\n    try:\n        return int(x)\n    except:\n        return 0\n",
        encoding="utf-8",
    )
    spec = repo / "SPEC.md"
    spec.write_text(
        "# Remediation Test\n## Requirements\n- Implement `parse` that MUST avoid panics.\n",
        encoding="utf-8",
    )
    db_path = repo / ".specledger" / "ledger.db"
    assert (
        cli_main(
            [
                "init",
                "--spec",
                str(spec),
                "--pack",
                "python-strict",
                "--pack",
                "rust-safe",
                "--repo",
                str(repo),
                "--db",
                str(db_path),
            ]
        )
        == 0
    )

    hook_result = run_hook_check(
        repo_root=repo,
        db_path=db_path,
        claude_stop_payload=json.dumps({"last_assistant_message": "Done."}),
    )
    assert hook_result.exit_code == 2
    assert hook_result.certificate is not None

    # Markdown report includes Actionable Remediation Steps with exact file:line, rule ID, and fix hint
    report = hook_result.certificate.markdown_report
    assert "### Actionable Remediation Steps" in report
    assert "src/lib.rs:2" in report
    assert "rust-safe/rust-no-prod-unwrap" in report
    assert ".ok_or_else(...)" in report
    assert "src/app.py:4" in report
    assert "python-strict/py-bare-except" in report
    assert "specific exception type" in report

    # Hook stderr message ALSO carries actionable 1-line fixes
    assert "Fix:" in hook_result.message
    assert "src/lib.rs:2" in hook_result.message
    assert "src/app.py:4" in hook_result.message

    # Direct helper checks
    rems = format_remediation_lines(hook_result.certificate)
    assert any("rust-safe/rust-no-prod-unwrap" in line and "Fix:" in line for line in rems)
    assert ".ok_or_else(...)" in get_remediation_hint("rust-no-prod-unwrap")
    assert "specific exception type" in get_remediation_hint("py-bare-except")


def test_cli_demo_supports_all_languages() -> None:
    for lang in ("python", "ts", "go", "rust"):
        assert cli_main(["demo", "--lang", lang]) == 0


def test_multilang_symbol_stub_detection_and_pr_gate(tmp_path: Path) -> None:
    verifier = MultiLangVerifier()
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(
        "# Symbol Stubs\n## Requirements\n"
        "- Implement `tsStub` that MUST format payloads.\n"
        "- Export type `PayloadDto` that MUST define the response shape.\n"
        "- Implement `GoStub` that MUST close handles.\n"
        "- Implement `rust_stub` that MUST validate frames.\n"
        "- Define enum `FrameKind` that MUST classify frames.\n"
    )
    files = [
        (
            "web/fmt.ts",
            "export type PayloadDto = { id: string };\nexport function tsStub(): void {}\n",
        ),
        (
            "svc/close.go",
            'package svc\nfunc GoStub() {\n\tpanic("TODO")\n}\n',
        ),
        (
            "core/frame.rs",
            "pub enum FrameKind { Ping, Data }\npub fn rust_stub() {\n    todo!()\n}\n",
        ),
    ]
    signals = verifier.verify_required_symbols(ledger.obligations, files)
    by_sym = {s.matched_text: s for s in signals}
    assert "PayloadDto" not in by_sym
    assert "FrameKind" not in by_sym
    assert by_sym["tsStub"].category == SatisficingCategory.PLACEHOLDER_SHORTCUT
    assert by_sym["GoStub"].category == SatisficingCategory.PLACEHOLDER_SHORTCUT
    assert by_sym["rust_stub"].category == SatisficingCategory.PLACEHOLDER_SHORTCUT

    # End-to-end `specledger pr-gate` on polyglot repo catches violation and writes remediation report
    repo = tmp_path / "gate_repo"
    (repo / "web").mkdir(parents=True)
    (repo / "web" / "api.ts").write_text(
        "export function fetchData(x: any): void {\n  console.log(x);\n}\n",
        encoding="utf-8",
    )
    spec = repo / "SPEC.md"
    spec.write_text(
        "# Gate\n## Requirements\n- Implement `fetchData` that MUST use strict types.\n",
        encoding="utf-8",
    )
    comment_out = repo / "pr_comment.md"
    rc = cli_main(
        [
            "pr-gate",
            "--spec",
            str(spec),
            "--repo",
            str(repo),
            "--pack",
            "typescript-strict",
            "--comment-out",
            str(comment_out),
        ]
    )
    assert rc == 2
    md = comment_out.read_text(encoding="utf-8")
    assert "### Actionable Remediation Steps" in md
    assert "typescript-strict/ts-no-any-bypass" in md
    assert "typescript-strict/ts-no-console-log" in md
