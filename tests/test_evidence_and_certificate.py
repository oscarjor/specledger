"""Tests for EvidenceEngine, SQLite LedgerStore, and SHA-256 ProofCertificates."""

from __future__ import annotations

import json
from pathlib import Path

from specledger.compiler import SpecCompiler
from specledger.storage import LedgerStore
from specledger.types import EvidenceItem, ObligationStatus
from specledger.verifier.evidence_engine import (
    EvidenceEngine,
    verify_certificate_integrity,
)


def test_evidence_validation_against_disk_and_certificate_tamper_detection(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "calc.py").write_text(
        "def add_positive(a: int, b: int) -> int:\n"
        "    if a <= 0 or b <= 0:\n"
        "        raise ValueError('inputs must be positive')\n"
        "    return a + b\n",
        encoding="utf-8",
    )

    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(
        "# Calc\n## Requirements\n- Implement `add_positive` that MUST reject non-positive inputs.\n",
        packs=["python-strict"],
    )

    engine = EvidenceEngine()

    # 1. Missing evidence -> BLOCK with SILENT_OMISSION
    cert_missing = engine.verify(ledger, repo_root=repo)
    assert cert_missing.verdict == "BLOCK"
    assert cert_missing.obligations_missing == 1

    # 2. Fabricated out-of-bounds line evidence -> rejected -> BLOCK
    fake_ev = EvidenceItem(
        obligation_id="OBL-001",
        file_path="calc.py",
        line_start=50,
        line_end=60,
        symbol="add_positive",
        summary="Fake line citation",
    )
    cert_fake = engine.verify(ledger, repo_root=repo, extra_evidence=[fake_ev])
    assert cert_fake.verdict == "BLOCK"
    assert any(not e.passed for e in cert_fake.evidence if e.obligation_id == "OBL-001")

    # 3. Valid disk-backed evidence -> PASS with SHA-256 hash & integrity verification
    real_ev = EvidenceItem(
        obligation_id="OBL-001",
        file_path="calc.py",
        line_start=1,
        line_end=4,
        symbol="add_positive",
        summary="Validates positive inputs and returns sum",
    )
    cert_pass = engine.verify(
        ledger,
        repo_root=repo,
        summary_text="Implemented add_positive with explicit ValueError checks.",
        extra_evidence=[real_ev],
    )
    assert cert_pass.verdict == "PASS"
    assert len(cert_pass.certificate_hash) == 64
    assert verify_certificate_integrity(cert_pass, ledger) is True
    assert "SpecLedger Proof Certificate" in cert_pass.markdown_report
    assert cert_pass.certificate_hash in cert_pass.markdown_report

    # Tampering with the verdict invalidates the SHA-256 certificate integrity check
    tampered = cert_pass.model_copy(update={"verdict": "BLOCK"})
    assert verify_certificate_integrity(tampered, ledger) is False


def test_sqlite_ledger_store_persistence_and_json_export(tmp_path: Path) -> None:
    db_path = tmp_path / ".specledger" / "ledger.db"
    compiler = SpecCompiler()
    ledger = compiler.compile_markdown(
        "# Store Test\n## Requirements\n- MUST persist across restarts.\n"
    )

    with LedgerStore(db_path) as store:
        store.save_ledger(ledger)
        store.add_evidence(
            ledger.ledger_id,
            EvidenceItem(
                obligation_id="OBL-001",
                file_path="store.py",
                line_start=1,
                line_end=2,
                summary="Persisted in SQLite",
            ),
        )
        store.update_obligation_status(ledger.ledger_id, "OBL-001", ObligationStatus.VERIFIED)
        cert = EvidenceEngine().verify(store.get_active_ledger() or ledger)
        store.save_certificate(cert, metadata={"runner": "pytest"})

    # Re-open fresh SQLite connection to verify cross-restart persistence
    with LedgerStore(db_path) as reopened:
        loaded = reopened.get_active_ledger()
        assert loaded is not None
        assert loaded.ledger_id == ledger.ledger_id
        assert loaded.obligations[0].status == ObligationStatus.VERIFIED
        assert len(loaded.evidence) == 1

        latest_cert = reopened.get_latest_certificate(ledger.ledger_id)
        assert latest_cert is not None
        assert latest_cert.certificate_hash == cert.certificate_hash

        runs = reopened.list_verification_runs(ledger.ledger_id)
        assert len(runs) == 1
        assert runs[0]["metadata"]["runner"] == "pytest"

        exported = json.loads(reopened.export_ledger_json())
        assert exported["ledger"]["ledger_id"] == ledger.ledger_id
        assert exported["latest_certificate"]["verdict"] == "PASS"
