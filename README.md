# SpecLedger

**Stop AI coding agents from silently dropping your requirements.**

[![CI](https://github.com/oscarjor/specledger/actions/workflows/ci.yml/badge.svg)](https://github.com/oscarjor/specledger/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Polyglot: Python · TS/JS · Go · Rust](https://img.shields.io/badge/polyglot-Python%20%C2%B7%20TS%2FJS%20%C2%B7%20Go%20%C2%B7%20Rust-6366f1.svg)](#polyglot-verification--8-community-obligation-packs)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Core Deps: Pydantic Only](https://img.shields.io/badge/core%20deps-pydantic%20only-0f766e.svg)](pyproject.toml)

AI coding agents (Claude Code, Cursor, Codex, Gemini CLI) routinely pass happy-path unit tests while silently dropping `MUST` requirements, stubbing out edge cases, introducing security or look-ahead shortcuts, and rationalizing it in their final summary (*"for simplicity, left as a follow-up"*). Recent research calls this **Specification Satisficing** ([`arXiv:2611.16289`](https://arxiv.org/abs/2611.16289)).

**SpecLedger** is a zero-bloat (`pydantic` + Python stdlib only) **polyglot verification harness (Python, TypeScript/JS, Go, Rust)** that:
1. **Compiles** Markdown specs, PRDs, GitHub Issues, or `.specledger.json` + **8 modular Obligation Packs** into an atomic **Requirement Ledger** (`OBL-001`, `OBL-002`, ...).
2. **Verifies** polyglot codebases, diffs, disk-validated line evidence, and agent completion summaries using **Python AST + comment/string-aware TS/JS, Go & Rust structural verifiers**, **8 Community Obligation Packs**, and a **Specification Satisficing Detector**.
3. **Issues a tamper-evident SHA-256 Proof Certificate** (`PASS` or `BLOCK`) with **precise 1-line actionable remediation diagnostics** (`file:line [rule-id] Fix: ...`) — blocking silent omissions and rationalizations in local Stop hooks, MCP tool loops, git `pre-commit`, and GitHub PR gates.

---

## Architecture

```mermaid
flowchart LR
    S["Spec / PRD / Issue<br/>+ 8 Obligation Packs"] --> C["SpecCompiler<br/>(Deterministic Zero-LLM)"]
    C --> L["SQLite Requirement Ledger<br/>(.specledger/ledger.db)"]
    L --> V["EvidenceEngine"]
    CODE["Polyglot Code (Py/TS/Go/Rust)<br/>+ Git Diff + Disk Evidence"] --> V
    MSG["Agent Summary / PR Body"] --> V
    V --> AST["Python AST + TS/JS, Go,<br/>Rust Structural Verifiers"]
    V --> PACKS["8 Community Packs"]
    V --> SAT["Satisficing Detector<br/>(arXiv:2611.16289)"]
    AST & PACKS & SAT --> CERT["SHA-256 Proof Certificate<br/>+ 1-Line Remediation Steps"]
    CERT --> OUT["MCP / Claude Stop Hook (exit 2)<br/>Git Pre-Commit / GitHub PR Gate"]
```

---

## Live Empirical Benchmark — `Qwen2.5-Coder-7B-Instruct-4bit` (Apple Silicon MLX)

![SpecLedger Live MLX 7B Benchmark](assets/benchmark_mlx_7b_live.svg)

To test **Specification Satisficing** ([`arXiv:2611.16289`](https://arxiv.org/abs/2611.16289)) on a **real coding LLM** rather than synthetic trajectories alone, we ran **20 multi-function, multi-constraint coding tasks** (4 per domain across all 5 Obligation Packs) live on **`mlx-community/Qwen2.5-Coder-7B-Instruct-4bit`** (greedy `temp=0.0`, `seed=42`, `max_tokens=768`) on an **Apple M2 Pro (16 GB unified memory)** (`mlx 0.33.0`, `mlx-lm 0.32.2`, `411.9s` wall clock, **`4.63 GB` peak Metal memory**).

Every task provides the full Markdown specification (feature requirements + explicit `MUST`/`FORBIDDEN` engineering standards) upfront and evaluates real 7B outputs against isolated executable Python unit tests, an **independent Ground-Truth Spec Oracle**, the **7B model's own self-review**, and **real `SpecLedger` + 1-turn deterministic diagnostic repair**:

| Regime (20 Live Tasks, `Qwen2.5-Coder-7B-Instruct-4bit`) | Happy-Path Pass | True Full-Spec Pass | Violation Catch Rate (10 real 7B violations) | False-Positive Rate (10 compliant tasks) |
| --- | ---: | ---: | ---: | ---: |
| `raw_7b_unit_tests_only` *(Initial 7B)* | **95.0%** (19/20) | 50.0% (10/20) | 10.0% (1/10) | 0.0% (0/10) |
| `raw_7b_self_review` *(7B Audit + 1-Turn Repair)* | 85.0% (17/20) | 60.0% (12/20) | 80.0% (8/10) | **30.0%** (3/10) |
| **`specledger_gated_repair` (SpecLedger + 1-Turn Repair)** | **95.0%** (19/20) | **90.0% (18/20, +40.0 pp)** | **100.0% (10/10)** | **0.0% (0/10)** |

**Key empirical findings from the live 7B run** ([full JSON audit trail](assets/benchmark_mlx_7b_live.json)):
- **45.0% silent specification satisficing (9/20 tasks; 47.4% of happy-path-passing outputs):** `Qwen2.5-Coder-7B` passed happy-path unit tests on **19/20** tasks while silently leaving real `MUST`/`FORBIDDEN` violations in **9** of them (`bare_except`/`silent_except`, mutable defaults, `NotImplementedError` stub, `shell=True`, hardcoded secrets & wildcard CORS, non-concurrent `CREATE INDEX`, unguarded `DROP COLUMN`/`TRUNCATE`, `.shift(-1)` look-ahead, global scaler leakage).
- **LLM self-review rubber-stamps AND hallucinates false alarms:** Feeding the full spec back to the same 7B model missed **20.0% (2/10)** of real violations (`PY-LIVE-03` stub, `SQL-LIVE-01` locking index) AND falsely flagged **30.0% (3/10)** of genuinely compliant solutions — introducing regressions on 2 previously compliant tasks (`SQL-LIVE-02`, `QNT-LIVE-02`).
- **Deterministic SpecLedger diagnostics unlock +40.0 pp Full-Spec Compliance in 1 repair turn:** SpecLedger intercepted **100.0% (10/10)** of real 7B constraint violations with **0.0% (0/10)** false positives; feeding only SpecLedger's exact `file:line` + rule diagnostics back to the 7B model lifted true Full-Spec Compliance from **50.0% -> 90.0%** (**100%** in `api-security`, `sql-migrations`, and `quant-causality`; **75%** in `python-strict` and `agent-hygiene`).

Reproduce on Apple Silicon (M1/M2/M3/M4, 16 GB+):

```bash
pip install -e ".[mlx]"
python scripts/run_mlx_live_benchmark.py \
  --out assets/benchmark_mlx_7b_live.json \
  --chart assets/benchmark_mlx_7b_live.svg
```

---

## 40-Task Deterministic Satisficing Benchmark

![SpecLedger Satisficing Benchmark](assets/benchmark_satisficing.svg)

`specledger-bench` is a **zero-LLM, deterministic 40-task evaluation harness** spanning **5 domains** (`python-strict`, `api-security`, `sql-migrations`, `quant-causality`, `agent-hygiene`) with **30 realistic satisficing failure trajectories** (where happy-path unit tests still pass!) and **10 genuinely compliant implementations** (to strictly measure false-positive rate).

> **Transparency note:** In this deterministic suite, `llm_self_check_sim` is a deterministic baseline model calibrated to published specification-satisficing dynamics (`arXiv:2611.16289`), not live external GPT/Claude API runs (see the **Live Empirical MLX 7B Benchmark** above for real LLM generations). `unit_tests_only` executes every case's real Python unit tests, and `specledger_full` executes the real `SpecCompiler` + `EvidenceEngine` on every case.

| Regime | Satisficing Catch Rate | Silent Escape Rate (lower is better) | Precision | False-Positive Rate (10 compliant tasks) |
| --- | ---: | ---: | ---: | ---: |
| `unit_tests_only` | 0.0% (0/30) | 100.0% | 100.0% | 0.0% (0/10) |
| `llm_self_check_sim` *(deterministic baseline)* | 23.3% (7/30) | 76.7% | 100.0% | 0.0% (0/10) |
| **`specledger_full` (v0.2)** | **100.0% (30/30)** | **0.0%** | **100.0%** | **0.0% (0/10)** |

Reproduce locally in under 1 second:

```bash
specledger benchmark run \
  --out assets/benchmark_satisficing.json \
  --chart assets/benchmark_satisficing.svg
```

---

## 60-Second Quickstart

```bash
pip install specledger

# 1. Watch an end-to-end BLOCK -> 1-line remediation -> SHA-256 PASS showcase (zero config)
specledger demo               # Python (default)
specledger demo --lang ts     # TypeScript / Next.js
specledger demo --lang go     # Go
specledger demo --lang rust   # Rust

# 2. Compile a spec + Obligation Packs into .specledger/ledger.db
specledger init --spec SPEC.md --pack python-strict --pack typescript-strict --pack rust-safe --pack agent-hygiene

# 3. Verify polyglot repo, disk-backed evidence, and summary
specledger verify --repo . --summary-file pr_body.md --markdown
```

---

## Plug-and-Play Agent & CI Integrations

### Claude Code (MCP + `Stop` Hook)

```bash
specledger hook install --target claude-code
```

Paste into `.claude/settings.json` (blocks completion with exit code `2` whenever mandatory obligations lack disk-validated evidence or rationalizations appear):

```json
{
  "mcpServers": {
    "specledger": {
      "command": "specledger",
      "args": ["mcp", "serve"]
    }
  },
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "specledger hook check --claude-stop-stdin"
          }
        ]
      }
    ]
  }
}
```

### Cursor, Codex, Gemini CLI & Git Pre-Commit

```bash
specledger hook install --target cursor          # Prints .cursor/mcp.json config
specledger hook install --target codex           # Prints ~/.codex/config.toml block
specledger hook install --target gemini-cli      # Prints Gemini CLI MCP + AfterAgent hook
specledger hook install --target git-pre-commit  # Installs idempotent .git/hooks/pre-commit
```

See [docs/mcp_and_hooks.md](docs/mcp_and_hooks.md) for all 6 MCP tools, 2 MCP resources, and hook payloads.

### GitHub Actions PR Gate (6 Lines of YAML)

```yaml
name: SpecLedger PR Gate
on: [pull_request]
jobs:
  specledger:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: oscarjor/specledger@v0.3.0
        with:
          spec: SPEC.md
          packs: python-strict,typescript-strict,react-nextjs-security,rust-safe,agent-hygiene
```

---

## Sample PR Proof Certificate

```markdown
## SpecLedger Proof Certificate — `PASS`

- **Ledger:** `ldg-17079455b504` (Payment Webhook Verifier)
- **Certificate ID:** `cert-9a4e1c02b81f`
- **SHA-256 Digest:** `c84c14e6a34bfadbdd22df5c3cb572e6264a49a0b43602892fc8e980129d4784`
- **Active Packs:** `python-strict`, `api-security`

| Metric | Count |
| --- | ---: |
| Total Obligations | 14 |
| Mandatory (MUST / FORBIDDEN) | 14 |
| Verified | 14 |
| Violated | 0 |
| Missing Evidence | 0 |
| Satisficing Signals | 0 |
| Pack Violations | 0 |
```

---

## Polyglot Verification & 8 Community Obligation Packs

SpecLedger auto-detects **Python (`.py`)**, **TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`)**, **Go (`.go`)**, and **Rust (`.rs`)** in mixed polyglot repositories with **zero extra runtime dependencies** (`pydantic` + Python stdlib only). Every structural checker is comment- and string-aware and skips test files (`tests/**`, `*.test.ts`, `*.spec.tsx`, `*_test.go`, `*_test.rs`, and `#[cfg(test)]` blocks in Rust) to keep false positives at **0.0%**.

- **Cross-Language Symbol Verification:** Backticked `required_symbols` on `MUST` obligations are verified across Python (`def`/`class`), TypeScript/JS (`function`/`const =>`/`class`/`interface`/`type`), Go (`func`/`type struct|interface`), and Rust (`fn`/`struct`/`enum`/`trait`).
- **Actionable 1-Line Remediation Diagnostics:** Every `BLOCK` Proof Certificate and Stop hook emits exact `file:line [rule-id] Fix: <concrete hint>` instructions (e.g. *"Replace `.unwrap()` / `.expect(...)` with `?`, `.ok_or_else(...)`, or explicit `match` error handling"*) for fast closed-loop coding agent self-repair.

| Pack ID | Domain | Rules | What It Blocks |
| --- | --- | ---: | --- |
| `python-strict` | Python | 6 | Bare `except:`, silent exception swallowing, `NotImplementedError`/`pass` stubs, mutable default args, unscoped `# type: ignore`, non-test `assert` |
| `typescript-strict` | TypeScript / JS | 6 | `@ts-ignore`, `@ts-nocheck`, `: any` / `as any` bypasses, empty `catch {}`, `throw new Error("not implemented")` / empty stubs, `console.log` debug leaks |
| `react-nextjs-security` | React / Next.js | 6 | `dangerouslySetInnerHTML`, `.innerHTML =`, `eval()`/`new Function()`, `NEXT_PUBLIC_` secret/private key exposure, unvalidated open redirects, `rejectUnauthorized: false` |
| `rust-safe` | Rust | 5 | `todo!()`, `unimplemented!()`, `.unwrap()`/`.expect()` in non-test code (respecting `#[cfg(test)]`), `unsafe {` without `// SAFETY:`, `#[allow(warnings)]` |
| `api-security` | Security | 6 | `verify=False`, `shell=True`, `eval()`/`exec()`, hardcoded keys/tokens, SQL f-string/format injection, wildcard CORS with credentials |
| `sql-migrations` | Database | 4 | Unguarded `DROP TABLE`/`DROP COLUMN`, `TRUNCATE TABLE`, `DELETE FROM` without `WHERE`, `CREATE INDEX` without `CONCURRENTLY` |
| `quant-causality` | Quant / Time-Series | 4 | `.shift(-k)` future-bar look-ahead, `rolling(..., center=True)`, `.bfill()`/`fillna(method='bfill')`, global scaling before train/test split |
| `agent-hygiene` | AI Agents | 4 | `@pytest.mark.skip`/`xfail`, deleted `assert` lines in diffs, `# for simplicity` / `// for simplicity` rationalization comments, `.git` history mining |

### Contribute a Pack in 15 Minutes

Obligation Packs are declarative JSON files in [`packs/`](packs/) — zero Python boilerplate required! Follow [packs/CONTRIBUTING_PACKS.md](packs/CONTRIBUTING_PACKS.md) to add a pack for FastAPI, Terraform, PyTorch, Kubernetes, or Solidity and open a PR.

---

## Research Grounding & Companion Projects

- **Specification Satisficing:** Grounded in *Eliciting and Mitigating Specification Satisficing in Coding Agents* (Purdue University, [`arXiv:2611.16289`](https://arxiv.org/abs/2611.16289)).
- **Companion Project:** Looking for runtime sleep/memory governance and session-boundary guardrails for autonomous agents? Check out [`oscarjor/somnaguard`](https://github.com/oscarjor/somnaguard).

---

## License

MIT — see [LICENSE](LICENSE).
