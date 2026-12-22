"""SQLite persistence layer for Requirement Ledgers, evidence, and Proof Certificates."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from specledger.types import (
    EvidenceItem,
    Ledger,
    Obligation,
    ObligationStatus,
    ProofCertificate,
    utc_now,
)

DEFAULT_DB_RELPATH = Path(".specledger") / "ledger.db"


class LedgerStore:
    """SQLite-backed store for ledgers, obligations, evidence, and proof certificates."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path_str = str(db_path)
        if self._db_path_str != ":memory:":
            path = Path(self._db_path_str)
            path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path_str)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def __enter__(self) -> LedgerStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @property
    def db_path(self) -> str:
        """Return the configured SQLite database path."""
        return self._db_path_str

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                PRAGMA foreign_keys = ON;

                CREATE TABLE IF NOT EXISTS ledgers (
                    ledger_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    source_spec TEXT NOT NULL,
                    source_hash TEXT NOT NULL,
                    active_packs_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS obligations (
                    ledger_id TEXT NOT NULL,
                    obligation_id TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (ledger_id, obligation_id),
                    FOREIGN KEY (ledger_id) REFERENCES ledgers(ledger_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_pk INTEGER PRIMARY KEY AUTOINCREMENT,
                    ledger_id TEXT NOT NULL,
                    obligation_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    FOREIGN KEY (ledger_id) REFERENCES ledgers(ledger_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS certificates (
                    certificate_id TEXT PRIMARY KEY,
                    ledger_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    certificate_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    FOREIGN KEY (ledger_id) REFERENCES ledgers(ledger_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS verification_runs (
                    run_id TEXT PRIMARY KEY,
                    ledger_id TEXT NOT NULL,
                    certificate_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    certificate_hash TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (ledger_id) REFERENCES ledgers(ledger_id) ON DELETE CASCADE,
                    FOREIGN KEY (certificate_id) REFERENCES certificates(certificate_id) ON DELETE CASCADE
                );
                """
            )

    def save_ledger(self, ledger: Ledger, *, set_active: bool = True) -> Ledger:
        """Persist a full ledger (replacing existing obligations/evidence for that ledger_id)."""
        now_iso = utc_now().isoformat()
        updated = ledger.model_copy(update={"updated_at": datetime.fromisoformat(now_iso)})
        with self._conn:
            if set_active:
                self._conn.execute("UPDATE ledgers SET is_active = 0")
            self._conn.execute(
                """
                INSERT INTO ledgers (
                    ledger_id, title, source_spec, source_hash,
                    active_packs_json, created_at, updated_at, is_active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ledger_id) DO UPDATE SET
                    title = excluded.title,
                    source_spec = excluded.source_spec,
                    source_hash = excluded.source_hash,
                    active_packs_json = excluded.active_packs_json,
                    updated_at = excluded.updated_at,
                    is_active = CASE WHEN ? = 1 THEN 1 ELSE ledgers.is_active END
                """,
                (
                    updated.ledger_id,
                    updated.title,
                    updated.source_spec,
                    updated.source_hash,
                    json.dumps(updated.active_packs),
                    updated.created_at.isoformat(),
                    updated.updated_at.isoformat(),
                    1 if set_active else 0,
                    1 if set_active else 0,
                ),
            )
            self._conn.execute(
                "DELETE FROM obligations WHERE ledger_id = ?",
                (updated.ledger_id,),
            )
            for position, obligation in enumerate(updated.obligations):
                self._conn.execute(
                    """
                    INSERT INTO obligations (ledger_id, obligation_id, position, status, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        updated.ledger_id,
                        obligation.id,
                        position,
                        obligation.status.value,
                        obligation.model_dump_json(),
                    ),
                )
            self._conn.execute(
                "DELETE FROM evidence WHERE ledger_id = ?",
                (updated.ledger_id,),
            )
            for item in updated.evidence:
                self._conn.execute(
                    """
                    INSERT INTO evidence (ledger_id, obligation_id, payload_json, recorded_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        updated.ledger_id,
                        item.obligation_id,
                        item.model_dump_json(),
                        item.recorded_at.isoformat(),
                    ),
                )
        return updated

    def _hydrate_ledger(self, row: sqlite3.Row) -> Ledger:
        ledger_id = str(row["ledger_id"])
        obl_rows = self._conn.execute(
            """
            SELECT payload_json FROM obligations
            WHERE ledger_id = ?
            ORDER BY position ASC
            """,
            (ledger_id,),
        ).fetchall()
        ev_rows = self._conn.execute(
            """
            SELECT payload_json FROM evidence
            WHERE ledger_id = ?
            ORDER BY evidence_pk ASC
            """,
            (ledger_id,),
        ).fetchall()
        obligations = [Obligation.model_validate_json(r["payload_json"]) for r in obl_rows]
        evidence = [EvidenceItem.model_validate_json(r["payload_json"]) for r in ev_rows]
        return Ledger(
            ledger_id=ledger_id,
            title=str(row["title"]),
            source_spec=str(row["source_spec"]),
            source_hash=str(row["source_hash"]),
            active_packs=json.loads(str(row["active_packs_json"])),
            obligations=obligations,
            evidence=evidence,
            created_at=datetime.fromisoformat(str(row["created_at"])),
            updated_at=datetime.fromisoformat(str(row["updated_at"])),
        )

    def get_ledger(self, ledger_id: str) -> Ledger | None:
        """Fetch a ledger by its ID."""
        row = self._conn.execute(
            "SELECT * FROM ledgers WHERE ledger_id = ?",
            (ledger_id,),
        ).fetchone()
        if row is None:
            return None
        return self._hydrate_ledger(row)

    def get_active_ledger(self) -> Ledger | None:
        """Fetch the currently active ledger, falling back to the most recently updated ledger."""
        row = self._conn.execute(
            "SELECT * FROM ledgers WHERE is_active = 1 ORDER BY updated_at DESC LIMIT 1"
        ).fetchone()
        if row is None:
            row = self._conn.execute(
                "SELECT * FROM ledgers ORDER BY updated_at DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return self._hydrate_ledger(row)

    def list_ledgers(self) -> list[Ledger]:
        """List all stored ledgers ordered by most recently updated."""
        rows = self._conn.execute("SELECT * FROM ledgers ORDER BY updated_at DESC").fetchall()
        return [self._hydrate_ledger(row) for row in rows]

    def update_obligation_status(
        self, ledger_id: str, obligation_id: str, status: ObligationStatus
    ) -> None:
        """Update the persisted status of a single obligation."""
        row = self._conn.execute(
            "SELECT payload_json FROM obligations WHERE ledger_id = ? AND obligation_id = ?",
            (ledger_id, obligation_id),
        ).fetchone()
        if row is None:
            raise KeyError(f"Obligation {obligation_id!r} not found in ledger {ledger_id!r}")
        obligation = Obligation.model_validate_json(row["payload_json"]).model_copy(
            update={"status": status}
        )
        now_iso = utc_now().isoformat()
        with self._conn:
            self._conn.execute(
                """
                UPDATE obligations
                SET status = ?, payload_json = ?
                WHERE ledger_id = ? AND obligation_id = ?
                """,
                (status.value, obligation.model_dump_json(), ledger_id, obligation_id),
            )
            self._conn.execute(
                "UPDATE ledgers SET updated_at = ? WHERE ledger_id = ?",
                (now_iso, ledger_id),
            )

    def add_evidence(self, ledger_id: str, item: EvidenceItem) -> None:
        """Append an evidence item to an existing ledger."""
        ledger = self.get_ledger(ledger_id)
        if ledger is None:
            raise KeyError(f"Ledger {ledger_id!r} not found")
        now_iso = utc_now().isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO evidence (ledger_id, obligation_id, payload_json, recorded_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    item.obligation_id,
                    item.model_dump_json(),
                    item.recorded_at.isoformat(),
                ),
            )
            self._conn.execute(
                "UPDATE ledgers SET updated_at = ? WHERE ledger_id = ?",
                (now_iso, ledger_id),
            )

    def get_evidence(self, ledger_id: str, obligation_id: str | None = None) -> list[EvidenceItem]:
        """Return evidence items recorded for a ledger (optionally filtered by obligation_id)."""
        if obligation_id is None:
            rows = self._conn.execute(
                "SELECT payload_json FROM evidence WHERE ledger_id = ? ORDER BY evidence_pk ASC",
                (ledger_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT payload_json FROM evidence
                WHERE ledger_id = ? AND obligation_id = ?
                ORDER BY evidence_pk ASC
                """,
                (ledger_id, obligation_id),
            ).fetchall()
        return [EvidenceItem.model_validate_json(r["payload_json"]) for r in rows]

    def save_certificate(
        self,
        certificate: ProofCertificate,
        *,
        metadata: dict[str, Any] | None = None,
    ) -> ProofCertificate:
        """Persist a ProofCertificate and record an audit entry in verification_runs."""
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        meta_json = json.dumps(metadata or {}, sort_keys=True)
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO certificates (
                    certificate_id, ledger_id, verdict, certificate_hash,
                    payload_json, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    certificate.certificate_id,
                    certificate.ledger_id,
                    certificate.verdict,
                    certificate.certificate_hash,
                    certificate.model_dump_json(),
                    certificate.generated_at.isoformat(),
                ),
            )
            self._conn.execute(
                """
                INSERT INTO verification_runs (
                    run_id, ledger_id, certificate_id, verdict,
                    certificate_hash, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    certificate.ledger_id,
                    certificate.certificate_id,
                    certificate.verdict,
                    certificate.certificate_hash,
                    meta_json,
                    certificate.generated_at.isoformat(),
                ),
            )
        return certificate

    def get_latest_certificate(self, ledger_id: str | None = None) -> ProofCertificate | None:
        """Return the most recently generated ProofCertificate."""
        if ledger_id is None:
            row = self._conn.execute(
                "SELECT payload_json FROM certificates ORDER BY generated_at DESC LIMIT 1"
            ).fetchone()
        else:
            row = self._conn.execute(
                """
                SELECT payload_json FROM certificates
                WHERE ledger_id = ?
                ORDER BY generated_at DESC LIMIT 1
                """,
                (ledger_id,),
            ).fetchone()
        if row is None:
            return None
        return ProofCertificate.model_validate_json(row["payload_json"])

    def list_certificates(self, ledger_id: str | None = None) -> list[ProofCertificate]:
        """List stored certificates ordered from newest to oldest."""
        if ledger_id is None:
            rows = self._conn.execute(
                "SELECT payload_json FROM certificates ORDER BY generated_at DESC"
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT payload_json FROM certificates
                WHERE ledger_id = ?
                ORDER BY generated_at DESC
                """,
                (ledger_id,),
            ).fetchall()
        return [ProofCertificate.model_validate_json(r["payload_json"]) for r in rows]

    def list_verification_runs(self, ledger_id: str | None = None) -> list[dict[str, Any]]:
        """List verification run audit records."""
        if ledger_id is None:
            rows = self._conn.execute(
                "SELECT * FROM verification_runs ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM verification_runs WHERE ledger_id = ? ORDER BY created_at DESC",
                (ledger_id,),
            ).fetchall()
        return [
            {
                "run_id": str(r["run_id"]),
                "ledger_id": str(r["ledger_id"]),
                "certificate_id": str(r["certificate_id"]),
                "verdict": str(r["verdict"]),
                "certificate_hash": str(r["certificate_hash"]),
                "metadata": json.loads(str(r["metadata_json"])),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def export_ledger_json(self, ledger_id: str | None = None) -> str:
        """Export a ledger and its latest certificate as formatted JSON."""
        ledger = self.get_active_ledger() if ledger_id is None else self.get_ledger(ledger_id)
        if ledger is None:
            raise KeyError("No ledger found to export")
        latest_cert = self.get_latest_certificate(ledger.ledger_id)
        payload: dict[str, Any] = {
            "ledger": ledger.model_dump(mode="json"),
            "latest_certificate": (
                latest_cert.model_dump(mode="json") if latest_cert is not None else None
            ),
        }
        return json.dumps(payload, indent=2, sort_keys=True)
