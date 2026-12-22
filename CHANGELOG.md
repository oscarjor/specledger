# Changelog

All notable changes to **SpecLedger** are documented in this file.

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
