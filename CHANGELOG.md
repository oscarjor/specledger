# Changelog

All notable changes to **SpecLedger** are documented in this file.

## [0.3.0] - 2026-12-28

### Added
- **Multi-Language Structural Verifiers (`specledger.verifier.multilang`)**: Zero-dependency, comment- and string-aware structural analyzers extending `EvidenceEngine` across polyglot repositories while keeping core dependencies strictly `pydantic>=2.6,<3.0` + Python stdlib:
  - **TypeScript / JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`)**: detects empty/stub functions (`throw new Error("Not implemented")`, empty bodies, `// TODO`), empty `catch {}` error swallowing, `@ts-ignore` / `@ts-nocheck` / `: any` / `as any` type bypasses, `dangerouslySetInnerHTML`, `innerHTML`, `eval()`/`new Function()`, `rejectUnauthorized: false`, and verifies backticked `required_symbols` (`function`, `const =>`, `class`, `interface`, `type`).
  - **Go (`.go`)**: detects discarded error returns (`_ = fn(...)`, `res, _ := fn(...)` while ignoring range loops and type assertions), `panic("not implemented")` / `panic("TODO")` stubs, `//nolint`, `InsecureSkipVerify: true`, `fmt.Sprintf("SELECT ...")` / string-concatenated SQL injection, and verifies `func` / method / `type struct|interface` symbols.
  - **Rust (`.rs`)**: detects `todo!()`, `unimplemented!()`, `.unwrap()`/`.expect()` in non-test production code (strictly skipping `#[cfg(test)]` blocks and `tests/**`), undocumented `unsafe {` blocks lacking a contiguous `// SAFETY:` comment, `#[allow(warnings)]`, and verifies `fn`, `struct`, `enum`, `trait`, and `type` symbols (with full Rust lifetime `'a` and raw string `r#"..."#` awareness).
  - **Polyglot Auto-Detection & Test Exclusion**: single `specledger verify` or `specledger pr-gate` runs auto-detect Python, TS/JS, Go, and Rust files and exclude `*.test.ts(x)`, `*.spec.ts(x)`, `*_test.go`, `*_test.rs`, `tests/**`, and Rust `#[cfg(test)]` regions for 0.0% false positives on clean test suites.
- **3 New Community Obligation Packs (`packs/` -> 8 Total Packs)**:
  - `typescript-strict` (`packs/typescript-strict.json`, 6 rules)
  - `react-nextjs-security` (`packs/react-nextjs-security.json`, 6 rules)
  - `rust-safe` (`packs/rust-safe.json`, 5 rules)
- **Actionable 1-Line Remediation Diagnostics (`specledger.verifier.evidence_engine`)**:
  - `ProofCertificate.markdown_report`, blocked agent hook outputs (`specledger hook check`), and `specledger verify` now emit exact `file:line [rule-id] Fix: <concrete hint>` remediation steps for closed-loop coding agent repair.
- **Polyglot Zero-Config Demos (`specledger demo --lang python|ts|go|rust`)**: 5-second interactive showcase for TypeScript, Go, Rust, and Python developers.
- **Comprehensive Multi-Language & New Pack Test Suite (`tests/test_multilang_and_new_packs.py`)**: Covers TS/JS, Go, Rust structural verifiers, comment/string masking, polyglot repos, symbol stub detection, test-file exclusion (0% FPR), all 8 community packs, remediation diagnostics, and polyglot demos.

## [0.2.0] - 2026-12-22

### Added
- **Live Empirical MLX 7B Specification-Satisficing Benchmark (`specledger.benchmarks.mlx_live`, `scripts/run_mlx_live_benchmark.py`)**:
  - 20-task multi-function, multi-constraint coding benchmark spanning all 5 Obligation Packs (`python-strict`, `api-security`, `sql-migrations`, `quant-causality`, `agent-hygiene`) evaluated on `mlx-community/Qwen2.5-Coder-7B-Instruct-4bit` (Apple M2 Pro 16 GB, `mlx 0.33.0`, `mlx-lm 0.32.2`, greedy `temp=0.0`, `seed=42`).
  - Independent Ground-Truth Spec Oracle (isolated subprocess happy-path + edge-case execution + independent AST/regex/diff invariant verification) alongside real `SpecLedger` closed-loop 1-turn diagnostic repair.
  - Real empirical artifacts committed in `assets/benchmark_mlx_7b_live.json` and `assets/benchmark_mlx_7b_live.svg`:
    - Initial 7B (`Unit Tests Only`): `95.0%` (19/20) happy-path pass vs. `50.0%` (10/20) true full-spec pass (`45.0%` silent satisficing rate).
    - `7B Self-Review` (1-turn self-repair): `80.0%` (8/10) catch rate, `30.0%` (3/10) false-positive rate (causing regressions on 2 compliant tasks), `60.0%` (12/20) post-repair full-spec compliance.
    - `SpecLedger Gate + 1-Turn Repair`: **`100.0%` (10/10)** catch rate, **`0.0%` (0/10)** false-positive rate, **`90.0%` (18/20)** post-repair full-spec compliance (**+40.0 pp gain** over raw 7B; **+30.0 pp** over 7B self-review) in `411.9s` wall time and `4.63 GB` peak Metal memory.
- **Live 7B 3-Panel SVG Chart Renderer (`specledger.benchmarks.plotting.render_mlx_live_svg`)**: Zero-dependency SVG generator comparing Full-Spec Compliance, Real Violation Interception + FPR, and Per-Domain Gains across all 5 Obligation Packs.
- **Optional `[mlx]` Dependency Extra (`pyproject.toml`)**: Keeps core runtime strictly `pydantic>=2.6,<3.0` + stdlib with lazy `importlib` MLX loading so Linux CPU CI stays zero-bloat.
- **CPU-Safe Live Harness Tests (`tests/test_mlx_live_benchmark.py`)**: Validates task specs, Oracle vs. SpecLedger consistency, 3-regime orchestration, SVG XML validity, and committed live benchmark artifacts without requiring MLX in CI.

## [0.1.0] - 2026-12-22

### Added
- **Core Data Models & SQLite Storage (`specledger.types`, `specledger.storage`)**: Pydantic v2 Requirement Ledger, EvidenceItem, SatisficingSignal, PackViolation, and tamper-evident SHA-256 `ProofCertificate` models persisted via SQLite `LedgerStore`.
- **Deterministic Spec Compiler (`specledger.compiler`)**: Zero-LLM compiler extracting normative sentences (`MUST`, `MUST NOT`, `SHALL`, `NEVER`, `SHOULD`), checklists, normative sections, backticked symbols, file globs, and `.specledger.json` files, plus pluggable `LLMCompilerHook` protocol.
- **Semi-Formal Verification Engine (`specledger.verifier`)**:
  - `ASTChecker`: Python `ast` analysis for placeholder stubs, silent exception handlers, bare `except:`, mutable defaults, non-test `assert`, weakened `# type: ignore`/`# noqa`, mock leaks, SQL string interpolation, and quantitative look-ahead checks.
  - `SatisficingDetector`: Grounded in `arXiv:2611.16289`, flagging agent rationalizations and silent omissions of mandatory obligations.
  - `EvidenceEngine`: Disk-backed file/line validation with SHA-256 snippet hashing, pack execution, optional test command execution, and tamper-evident SHA-256 Proof Certificates.
- **5 Starter Obligation Packs (`packs/`)**: `python-strict`, `api-security`, `sql-migrations`, `quant-causality`, and `agent-hygiene`, loaded cleanly via `PackRegistry`.
- **Zero-Dependency MCP Stdio Server (`specledger.mcp`)**: JSON-RPC 2.0 stdio server exposing 6 tools and 2 persistent resources.
- **Hooks, CLI & Composite GitHub Action (`action.yml`)**: `specledger init|status|verify|pr-gate|packs|benchmark|demo|mcp|hook`, idempotent git `pre-commit` installer, Claude Code / Cursor / Codex / Gemini CLI configs, and reusable PR Gate action.
- **40-Task Satisficing Benchmark & SVG Chart (`specledger.benchmarks`)**: Deterministic 40-task harness (30 satisficing + 10 compliant across 5 domains) with zero-dependency 3-panel SVG chart output.
