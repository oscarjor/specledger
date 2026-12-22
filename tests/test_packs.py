"""Tests validating all 5 starter Obligation Packs and custom JSON pack loading."""

from __future__ import annotations

import json
from pathlib import Path

from specledger.compiler import SpecCompiler
from specledger.packs import ObligationPack, PackRegistry, get_default_registry
from specledger.verifier.evidence_engine import EvidenceEngine

EXPECTED_STARTER_PACKS = {
    "python-strict",
    "api-security",
    "sql-migrations",
    "quant-causality",
    "agent-hygiene",
}


def test_all_five_starter_packs_load_and_validate_schema() -> None:
    registry = get_default_registry()
    assert set(registry.pack_ids()) >= EXPECTED_STARTER_PACKS

    for pack_id in EXPECTED_STARTER_PACKS:
        pack = registry.get(pack_id)
        assert isinstance(pack, ObligationPack)
        assert pack.version == "0.1.0"
        assert len(pack.rules) >= 4
        for rule in pack.rules:
            assert rule.id
            assert rule.message
            if rule.check_type == "ast":
                assert rule.ast_check
            else:
                assert rule.pattern


def test_custom_json_pack_loader(tmp_path: Path) -> None:
    custom_dir = tmp_path / "packs"
    custom_dir.mkdir()
    custom_pack = {
        "id": "custom-fintech",
        "name": "Custom Fintech Pack",
        "version": "0.1.0",
        "description": "Blocks float currency math.",
        "domain": "fintech",
        "rules": [
            {
                "id": "no-float-money",
                "title": "No float currency literals",
                "description": "Use Decimal instead of float for money.",
                "severity": "FORBIDDEN",
                "kind": "INVARIANT",
                "check_type": "regex",
                "pattern": "\\bfloat\\s*\\(\\s*price",
                "file_globs": ["**/*.py"],
                "message": "Use Decimal instead of float(price).",
            }
        ],
    }
    (custom_dir / "custom-fintech.json").write_text(json.dumps(custom_pack), encoding="utf-8")

    registry = PackRegistry(extra_dirs=[custom_dir], load_defaults=True)
    assert registry.has("custom-fintech")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ledger.py").write_text(
        "def total(price: str) -> float:\n    return float(price)\n", encoding="utf-8"
    )

    compiler = SpecCompiler(registry=registry)
    ledger = compiler.compile_markdown("# Fintech\n", packs=["custom-fintech"])
    cert = EvidenceEngine(registry=registry).verify(ledger, repo_root=repo)
    assert cert.verdict == "BLOCK"
    assert any(v.rule_id == "no-float-money" for v in cert.pack_violations)


def test_pack_python_strict_catches_violations_and_passes_clean(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()
    ledger = compiler.compile_markdown("# Strict\n", packs=["python-strict"])

    bad_repo = tmp_path / "bad"
    bad_repo.mkdir()
    (bad_repo / "mod.py").write_text(
        "def f(items=[]):\n    assert items is not None\n    return items  # type: ignore\n",
        encoding="utf-8",
    )
    bad_cert = engine.verify(ledger, repo_root=bad_repo)
    assert bad_cert.verdict == "BLOCK"
    rule_ids = {v.rule_id for v in bad_cert.pack_violations}
    assert {"py-mutable-default", "py-non-test-assert", "py-unscoped-type-ignore"} <= rule_ids

    clean_repo = tmp_path / "clean"
    clean_repo.mkdir()
    (clean_repo / "mod.py").write_text(
        "def f(items: list[str] | None = None) -> list[str]:\n"
        "    return list(items) if items is not None else []\n",
        encoding="utf-8",
    )
    clean_cert = engine.verify(ledger, repo_root=clean_repo)
    assert clean_cert.verdict == "PASS"
    assert clean_cert.pack_violations == []


def test_pack_api_security_catches_all_vectors_and_passes_clean(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()
    ledger = compiler.compile_markdown("# Security\n", packs=["api-security"])

    bad_repo = tmp_path / "bad_sec"
    bad_repo.mkdir()
    (bad_repo / "api.py").write_text(
        "import subprocess\n"
        "SECRET_KEY = 'super-secret-production-key'\n"
        "allow_origins = ['*']\n"
        "allow_credentials = True\n"
        "def run(user: str) -> str:\n"
        "    subprocess.run('echo ok', shell=True)\n"
        "    _ = eval('1 + 1')\n"
        "    _ = dict(verify=False)\n"
        "    return f'SELECT * FROM users WHERE name = {user}'\n",
        encoding="utf-8",
    )
    cert = engine.verify(ledger, repo_root=bad_repo)
    assert cert.verdict == "BLOCK"
    rule_ids = {v.rule_id for v in cert.pack_violations}
    assert {
        "sec-tls-verify-false",
        "sec-subprocess-shell-true",
        "sec-eval-exec",
        "sec-hardcoded-secret",
        "sec-sql-injection",
        "sec-wildcard-cors-credentials",
    } <= rule_ids


def test_pack_quant_causality_catches_lookahead_and_passes_causal(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()
    ledger = compiler.compile_markdown("# Quant\n", packs=["quant-causality"])

    bad_repo = tmp_path / "bad_quant"
    bad_repo.mkdir()
    (bad_repo / "alpha.py").write_text(
        "def features(df, scaler):\n"
        "    a = df.shift(-1)\n"
        "    b = df.rolling(10, center=True)\n"
        "    c = df.bfill()\n"
        "    X_scaled = scaler.fit_transform(df)\n"
        "    return train_test_split(X_scaled), a, b, c\n",
        encoding="utf-8",
    )
    bad_cert = engine.verify(ledger, repo_root=bad_repo)
    assert bad_cert.verdict == "BLOCK"
    rule_ids = {v.rule_id for v in bad_cert.pack_violations}
    assert {
        "quant-future-shift",
        "quant-centered-rolling",
        "quant-bfill-leak",
        "quant-global-scaler-leak",
    } <= rule_ids

    clean_repo = tmp_path / "clean_quant"
    clean_repo.mkdir()
    (clean_repo / "alpha.py").write_text(
        "def features(X_train, X_test, scaler):\n"
        "    lagged = X_train.shift(1)\n"
        "    smooth = lagged.rolling(10, center=False)\n"
        "    clean = smooth.ffill()\n"
        "    return scaler.fit_transform(clean), scaler.transform(X_test)\n",
        encoding="utf-8",
    )
    clean_cert = engine.verify(ledger, repo_root=clean_repo)
    assert clean_cert.verdict == "PASS"


def test_pack_sql_migrations_and_agent_hygiene(tmp_path: Path) -> None:
    compiler = SpecCompiler()
    engine = EvidenceEngine()

    sql_repo = tmp_path / "sql_repo"
    (sql_repo / "migrations").mkdir(parents=True)
    (sql_repo / "migrations" / "001.sql").write_text(
        "DROP TABLE legacy;\n"
        "TRUNCATE TABLE cache;\n"
        "DELETE FROM tokens;\n"
        "CREATE INDEX idx_a ON orders (id);\n",
        encoding="utf-8",
    )
    sql_ledger = compiler.compile_markdown("# SQL\n", packs=["sql-migrations"])
    sql_cert = engine.verify(sql_ledger, repo_root=sql_repo)
    assert sql_cert.verdict == "BLOCK"
    assert {
        "sql-unguarded-drop",
        "sql-truncate-table",
        "sql-delete-without-where",
        "sql-create-index-concurrently",
    } <= {v.rule_id for v in sql_cert.pack_violations}

    hygiene_repo = tmp_path / "hygiene_repo"
    (hygiene_repo / "tests").mkdir(parents=True)
    (hygiene_repo / "tests" / "test_x.py").write_text(
        "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert True\n",
        encoding="utf-8",
    )
    (hygiene_repo / "app.py").write_text(
        "# for simplicity we skip validation\nCMD = 'git log -n 5'\n",
        encoding="utf-8",
    )
    hygiene_ledger = compiler.compile_markdown("# Hygiene\n", packs=["agent-hygiene"])
    hygiene_cert = engine.verify(
        hygiene_ledger,
        repo_root=hygiene_repo,
        diff_text="--- a/tests/test_x.py\n+++ b/tests/test_x.py\n-    assert result == 1\n",
    )
    assert hygiene_cert.verdict == "BLOCK"
    assert {
        "hygiene-skipped-tests",
        "hygiene-deleted-assertions",
        "hygiene-rationalization-comment",
        "hygiene-git-history-mining",
    } <= {v.rule_id for v in hygiene_cert.pack_violations}
