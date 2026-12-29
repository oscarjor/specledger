# MCP Server & Agent Hooks Guide

SpecLedger ships with a **zero-dependency JSON-RPC 2.0 stdio MCP server** and **plug-and-play hooks** for Claude Code, Cursor, Codex, Gemini CLI, git `pre-commit`, and GitHub Actions — supporting **polyglot repositories (Python, TypeScript/JS, Go, Rust)** and **8 built-in Community Obligation Packs**.

---

## MCP Stdio Server

Start the server against a repository and SQLite ledger database:

```bash
specledger mcp serve --repo /path/to/repo --db /path/to/repo/.specledger/ledger.db
```

- Framing: newline-delimited JSON-RPC 2.0 (`2024-11-05` & `2025-03-26`).
- `stdout` carries strictly JSON-RPC messages; diagnostic logs go only to `stderr`.
- All ledgers, disk-verified evidence items, and SHA-256 Proof Certificates persist across restarts in SQLite.

### Exposed Tools (6)

| Tool | Purpose |
| --- | --- |
| `specledger_compile_spec` | Compile Markdown or `.specledger.json` + Obligation Packs into the active Requirement Ledger. |
| `specledger_list_obligations` | List obligations in the active (or specified) ledger, optionally filtered by status. |
| `specledger_submit_evidence` | Link an obligation (`OBL-001`) to `file_path:line_start-line_end`, validate lines on disk, and record SHA-256 `snippet_hash`. |
| `specledger_verify_completion` | Run polyglot AST/structural checks (Python, TS/JS, Go, Rust) + 8 Obligation Packs + Satisficing Detector + Evidence checks and return a tamper-evident SHA-256 `ProofCertificate` with 1-line remediation steps. |
| `specledger_audit_summary` | Audit an agent summary, commit message, or PR description for specification-satisficing rationalizations. |
| `specledger_list_packs` | Inspect all available built-in and repo-local Obligation Packs and rules. |

### Exposed Resources (2)

- `specledger://ledger/active` — Active Requirement Ledger JSON.
- `specledger://certificate/latest` — Latest issued `ProofCertificate` JSON.

---

## Agent & Git Hooks

### `specledger hook check`

Exits with code **`0`** on `PASS` and code **`2`** on `BLOCK` — printing **actionable 1-line remediation steps** (`file:line [rule-id] Fix: <concrete hint>`) to `stderr` so Claude Code / Cursor / Gemini CLI can immediately repair violations across Python, TypeScript/JS, Go, and Rust files in a single turn.

Example blocked diagnostic output:

```text
SpecLedger BLOCK (0 missing, 2 violated, 2 satisficing signal(s), 2 pack violation(s)):
- `src/lib.rs:2` [`rust-safe/rust-no-prod-unwrap`] Fix: Replace `.unwrap()` / `.expect(...)` with `?`, `.ok_or_else(...)`, or explicit `match` error handling.
- `src/app.py:4` [`python-strict/py-bare-except`] Fix: Replace bare `except:` with a specific exception type and log or re-raise.
```

```bash
# Audit Claude Code / Cursor / Gemini CLI Stop or PreToolUse JSON payload from stdin
specledger hook check --repo . --claude-stop-stdin

# Audit staged git diff on pre-commit
specledger hook check --repo . --staged

# Audit an explicit summary file
specledger hook check --repo . --summary-file .github/pr_body.md
```

### `specledger hook install`

Generates safe, ready-to-paste client configs without silently mutating `~/.claude` or `~/.cursor` unless you explicitly pass `--output`:

```bash
specledger hook install --target claude-code
specledger hook install --target cursor
specledger hook install --target codex
specledger hook install --target gemini-cli
specledger hook install --target github-action
specledger hook install --target git-pre-commit --repo .
```
