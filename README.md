# SpecLedger

**Stop AI coding agents from silently dropping your requirements.**

[![CI](https://github.com/oscarjor/specledger/actions/workflows/ci.yml/badge.svg)](https://github.com/oscarjor/specledger/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Core Deps: Pydantic Only](https://img.shields.io/badge/core%20deps-pydantic%20only-0f766e.svg)](pyproject.toml)

AI coding agents (Claude Code, Cursor, Codex, Gemini CLI) routinely pass happy-path unit tests while silently dropping `MUST` requirements, stubbing out edge cases, introducing security or look-ahead shortcuts, and rationalizing it in their final summary (*"for simplicity, left as a follow-up"*). Recent research calls this **Specification Satisficing** ([`arXiv:2611.16289`](https://arxiv.org/abs/2611.16289)).

**SpecLedger** is a zero-bloat (`pydantic` + Python stdlib only) verification harness that:
1. **Compiles** Markdown specs, PRDs, GitHub Issues, or `.specledger.json` + modular **Obligation Packs** into an atomic **Requirement Ledger** (`OBL-001`, `OBL-002`, ...).
2. **Verifies** code, diffs, disk-validated line evidence, and agent completion summaries using **Python AST analysis**, **Obligation Packs**, and a **Specification Satisficing Detector**.
3. **Issues a tamper-evident SHA-256 Proof Certificate** (`PASS` or `BLOCK`) — blocking silent omissions and rationalizations in local Stop hooks, MCP tool loops, git `pre-commit`, and GitHub PR gates.

---

## Architecture

```mermaid
flowchart LR
    S["Spec / PRD / Issue<br/>+ Obligation Packs"] --> C["SpecCompiler<br/>(Deterministic Zero-LLM)"]
    C --> L["SQLite Requirement Ledger<br/>(.specledger/ledger.db)"]
    L --> V["EvidenceEngine"]
    CODE["Repo Code + Git Diff<br/>+ Disk Line Evidence"] --> V
    MSG["Agent Summary / PR Body"] --> V
    V --> AST["Python AST Checker"]
    V --> PACKS["5+ Obligation Packs"]
    V --> SAT["Satisficing Detector<br/>(arXiv:2611.16289)"]
    AST & PACKS & SAT --> CERT["SHA-256 Proof Certificate<br/>(PASS / BLOCK)"]
    CERT --> OUT["MCP / Claude Stop Hook (exit 2)<br/>Git Pre-Commit / GitHub PR Gate"]
```

---

## 40-Task Specification Satisficing Benchmark

![SpecLedger Satisficing Benchmark](assets/benchmark_satisficing.svg)

`specledger-bench` is a **deterministic, reproducible 40-task evaluation harness** spanning **5 domains** (`python-strict`, `api-security`, `sql-migrations`, `quant-causality`, `agent-hygiene`) with **30 realistic satisficing failure trajectories** (where happy-path unit tests still pass!) and **10 genuinely compliant implementations** (to strictly measure false-positive rate).

> **Transparency note:** `llm_self_check_sim` is a deterministic baseline model calibrated to published specification-satisficing dynamics (`arXiv:2611.16289`), not live external GPT/Claude API runs. `unit_tests_only` executes every case's real Python unit tests, and `specledger_full` executes the real `SpecCompiler` + `EvidenceEngine` on every case.

| Regime | Satisficing Catch Rate | Silent Escape Rate (lower is better) | Precision | False-Positive Rate (10 compliant tasks) |
| --- | ---: | ---: | ---: | ---: |
| `unit_tests_only` | 0.0% (0/30) | 100.0% | 100.0% | 0.0% (0/10) |
| `llm_self_check_sim` *(deterministic baseline)* | 23.3% (7/30) | 76.7% | 100.0% | 0.0% (0/10) |
| **`specledger_full` (v0.1)** | **100.0% (30/30)** | **0.0%** | **100.0%** | **0.0% (0/10)** |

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

# 1. Watch an end-to-end BLOCK -> fix -> SHA-256 PASS showcase (zero config)
specledger demo

# 2. Compile a spec + Obligation Packs into .specledger/ledger.db
specledger init --spec SPEC.md --pack python-strict --pack api-security --pack agent-hygiene

# 3. Verify repo, disk-backed evidence, and summary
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
      - uses: oscarjor/specledger@v0.1.0
        with:
          spec: SPEC.md
          packs: python-strict,api-security,agent-hygiene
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

## Built-In Obligation Packs

| Pack ID | Domain | Rules | What It Blocks |
| --- | --- | ---: | --- |
| `python-strict` | Python | 6 | Bare `except:`, silent exception swallowing, `NotImplementedError`/`pass` stubs, mutable default args, unscoped `# type: ignore`, non-test `assert` |
| `api-security` | Security | 6 | `verify=False`, `shell=True`, `eval()`/`exec()`, hardcoded keys/tokens, SQL f-string/format injection, wildcard CORS with credentials |
| `sql-migrations` | Database | 4 | Unguarded `DROP TABLE`/`DROP COLUMN`, `TRUNCATE TABLE`, `DELETE FROM` without `WHERE`, `CREATE INDEX` without `CONCURRENTLY` |
| `quant-causality` | Quant / Time-Series | 4 | `.shift(-k)` future-bar look-ahead, `rolling(..., center=True)`, `.bfill()`/`fillna(method='bfill')`, global scaling before train/test split |
| `agent-hygiene` | AI Agents | 4 | `@pytest.mark.skip`/`xfail`, deleted `assert` lines in diffs, `# for simplicity` rationalization comments, `.git` history mining |

### Contribute a Pack in 15 Minutes

Obligation Packs are declarative JSON files in [`packs/`](packs/) — zero Python boilerplate required! Follow [packs/CONTRIBUTING_PACKS.md](packs/CONTRIBUTING_PACKS.md) to add a pack for FastAPI, Terraform, PyTorch, Kubernetes, or Solidity and open a PR.

---

## Research Grounding & Companion Projects

- **Specification Satisficing:** Grounded in *Eliciting and Mitigating Specification Satisficing in Coding Agents* (Purdue University, [`arXiv:2611.16289`](https://arxiv.org/abs/2611.16289)).
- **Companion Project:** Looking for runtime sleep/memory governance and session-boundary guardrails for autonomous agents? Check out [`oscarjor/somnaguard`](https://github.com/oscarjor/somnaguard).

---

## License

MIT — see [LICENSE](LICENSE).
