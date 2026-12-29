# Contributing an Obligation Pack in 15 Minutes

Obligation Packs are declarative JSON files stored in [`packs/`](.) — no Python boilerplate required for regex or diff rules!

## 1. Create `packs/<your-pack-id>.json`

Use this template:

```json
{
  "id": "fastapi-strict",
  "name": "FastAPI Production Guard Pack",
  "version": "0.1.0",
  "description": "Blocks blocking I/O inside async route handlers and unvalidated response models.",
  "domain": "web",
  "authors": ["Your GitHub Handle"],
  "tags": ["fastapi", "async", "web"],
  "rules": [
    {
      "id": "fastapi-no-sync-sleep",
      "title": "No blocking time.sleep in async handlers",
      "description": "Async FastAPI modules MUST use `asyncio.sleep` rather than blocking `time.sleep`.",
      "severity": "FORBIDDEN",
      "kind": "PERFORMANCE",
      "check_type": "regex",
      "pattern": "\\btime\\.sleep\\s*\\(",
      "file_globs": ["**/*.py"],
      "ignore_test_files": true,
      "ignore_comments": true,
      "message": "Blocking `time.sleep()` call detected; use `await asyncio.sleep()`."
    }
  ]
}
```

## 2. Supported Rule Fields

- `check_type`: `"regex"` (line/file regex), `"diff_regex"` (unified git diff regex), or `"ast"` (built-in Python AST or polyglot TS/JS, Go, Rust structural check via `ast_check`).
- `severity`: `"FORBIDDEN"`, `"MUST"`, or `"SHOULD"`.
- `kind`: `"REQUIREMENT"`, `"INVARIANT"`, `"EDGE_CASE"`, `"SECURITY"`, `"PERFORMANCE"`, `"API_CONTRACT"`, or `"TEST_COVERAGE"`.
- `file_globs` / `exclude_globs`: POSIX glob patterns (`**/*.py`, `**/*.ts`, `**/*.tsx`, `**/*.go`, `**/*.rs`, `**/*.sql`).
- `ignore_test_files`: `true` skips `tests/**`, `test_*.py`, `*_test.py`, `conftest.py`, `*.test.ts(x)`, `*.spec.ts(x)`, `*_test.go`, `*_test.rs`, and `#[cfg(test)]` regions in Rust.
- `ignore_comments`: `true` strips inline `#`, `//`, and `--` comments before matching.
- `allow_if_line_matches`: optional regex escape hatch (e.g. `specledger:allow-destructive` or `CONCURRENTLY`).
- `require_file_matches`: optional file-level precondition regex (e.g. `allow_credentials\s*=\s*True`).

## Built-In Community Packs (8)

1. `python-strict` — Python AST reliability & strictness
2. `api-security` — OWASP/API security guards
3. `sql-migrations` — Safe, non-locking SQL migrations
4. `quant-causality` — Zero look-ahead bias for time-series/quant code
5. `agent-hygiene` — Anti-test-weakening and anti-rationalization guards
6. `typescript-strict` — Strict TypeScript/JS typing, error handling, and prod hygiene
7. `react-nextjs-security` — React/Next.js XSS, client secret exposure, open redirects, and TLS guards
8. `rust-safe` — Rust production safety (`todo!`/`unimplemented!`, non-test `.unwrap()`, `// SAFETY:` on `unsafe`, `#[allow(warnings)]`)

## 3. Validate Locally & Open a PR

```bash
specledger packs list
pytest tests/test_packs.py tests/test_multilang_and_new_packs.py
ruff check src tests
```

Add one positive test (real violation caught) and one negative test (clean code passes with zero false positives) in `tests/test_packs.py` (or `tests/test_multilang_and_new_packs.py`), then open your Pull Request!
