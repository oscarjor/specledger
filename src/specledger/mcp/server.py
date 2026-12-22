"""Zero-dependency JSON-RPC 2.0 stdio MCP server for SpecLedger."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from specledger.compiler import SpecCompiler
from specledger.packs.registry import get_default_registry
from specledger.storage import DEFAULT_DB_RELPATH, LedgerStore
from specledger.types import EvidenceItem, ObligationStatus
from specledger.verifier.evidence_engine import EvidenceEngine
from specledger.verifier.satisficing_detector import SatisficingDetector

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
SERVER_NAME = "specledger"
SERVER_VERSION = "0.1.0"


def _tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "specledger_compile_spec",
            "description": (
                "Compile a Markdown specification, PRD, GitHub Issue, or .specledger.json "
                "plus Obligation Packs into a persistent Requirement Ledger."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_text": {
                        "type": "string",
                        "description": "Raw Markdown or JSON specification text.",
                    },
                    "spec_path": {
                        "type": "string",
                        "description": "Optional path to a spec file on disk (used if spec_text is omitted).",
                    },
                    "title": {
                        "type": "string",
                        "description": "Optional human-readable title for the ledger.",
                    },
                    "packs": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Obligation Pack IDs to merge (e.g. python-strict, api-security).",
                    },
                },
            },
        },
        {
            "name": "specledger_list_obligations",
            "description": "List obligations in the active (or specified) Requirement Ledger.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ledger_id": {"type": "string"},
                    "status": {
                        "type": "string",
                        "enum": ["PENDING", "VERIFIED", "VIOLATED", "WAIVED_BY_HUMAN"],
                    },
                },
            },
        },
        {
            "name": "specledger_submit_evidence",
            "description": (
                "Attach file/line code evidence to a specific obligation in the Requirement Ledger. "
                "Lines are validated against disk and hashed with SHA-256."
            ),
            "inputSchema": {
                "type": "object",
                "required": ["obligation_id", "file_path", "line_start", "line_end", "summary"],
                "properties": {
                    "obligation_id": {"type": "string"},
                    "file_path": {"type": "string"},
                    "line_start": {"type": "integer", "minimum": 1},
                    "line_end": {"type": "integer", "minimum": 1},
                    "summary": {"type": "string"},
                    "symbol": {"type": "string"},
                    "check_name": {"type": "string"},
                    "ledger_id": {"type": "string"},
                },
            },
        },
        {
            "name": "specledger_verify_completion",
            "description": (
                "Run full AST, Obligation Pack, Evidence, and Specification Satisficing verification "
                "to issue a tamper-evident SHA-256 Proof Certificate (PASS or BLOCK)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "summary_text": {"type": "string"},
                    "diff_text": {"type": "string"},
                    "ledger_id": {"type": "string"},
                    "repo_path": {"type": "string"},
                    "check_ast": {"type": "boolean"},
                },
            },
        },
        {
            "name": "specledger_audit_summary",
            "description": (
                "Scan an agent completion summary, commit message, or PR description for "
                "specification satisficing rationalizations."
            ),
            "inputSchema": {
                "type": "object",
                "required": ["summary_text"],
                "properties": {
                    "summary_text": {"type": "string"},
                    "location": {"type": "string"},
                },
            },
        },
        {
            "name": "specledger_list_packs",
            "description": "List all available built-in and repo-local Obligation Packs.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


def _resource_definitions() -> list[dict[str, Any]]:
    return [
        {
            "uri": "specledger://ledger/active",
            "name": "Active Requirement Ledger",
            "description": "JSON representation of the currently active SpecLedger Requirement Ledger.",
            "mimeType": "application/json",
        },
        {
            "uri": "specledger://certificate/latest",
            "name": "Latest Proof Certificate",
            "description": "JSON representation of the most recently issued SHA-256 Proof Certificate.",
            "mimeType": "application/json",
        },
    ]


class SpecLedgerMCPServer:
    """Pure-stdlib JSON-RPC 2.0 stdio MCP server backed by SQLite LedgerStore."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        repo_root: str | Path | None = None,
    ) -> None:
        self._repo_root = (
            Path(repo_root).resolve() if repo_root is not None else Path.cwd().resolve()
        )
        resolved_db = (
            Path(db_path) if db_path is not None else (self._repo_root / DEFAULT_DB_RELPATH)
        )
        self._store = LedgerStore(resolved_db)
        self._registry = get_default_registry(repo_root=self._repo_root)
        self._compiler = SpecCompiler(registry=self._registry)
        self._engine = EvidenceEngine(registry=self._registry)
        self._detector = SatisficingDetector()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._store.close()

    def handle_message(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        """Dispatch a single JSON-RPC 2.0 request and return the response dict (or None for notifications)."""
        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        # Notifications do not expect a JSON-RPC response.
        if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
            return None

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing method")

        try:
            if method == "initialize":
                client_version = str(params.get("protocolVersion", "2024-11-05"))
                negotiated = (
                    client_version
                    if client_version in SUPPORTED_PROTOCOL_VERSIONS
                    else "2024-11-05"
                )
                return self._ok(
                    req_id,
                    {
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                        },
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION,
                        },
                    },
                )

            if method == "ping":
                return self._ok(req_id, {})

            if method == "tools/list":
                return self._ok(req_id, {"tools": _tool_definitions()})

            if method == "tools/call":
                name = str(params.get("name", ""))
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    return self._error(req_id, -32602, "Tool arguments must be an object")
                result_data, is_error = self._call_tool(name, arguments)
                return self._ok(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(result_data, indent=2, sort_keys=True),
                            }
                        ],
                        "isError": is_error,
                    },
                )

            if method == "resources/list":
                return self._ok(req_id, {"resources": _resource_definitions()})

            if method == "resources/read":
                uri = str(params.get("uri", ""))
                return self._ok(req_id, self._read_resource(uri))

            return self._error(req_id, -32601, f"Method not found: {method}")
        except KeyError as exc:
            return self._error(req_id, -32602, str(exc))
        except Exception as exc:
            return self._error(req_id, -32603, f"Internal error: {exc}")

    def _call_tool(self, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if name == "specledger_compile_spec":
            spec_text = args.get("spec_text")
            spec_path = args.get("spec_path")
            title = args.get("title")
            packs = list(args.get("packs") or [])
            if spec_text:
                ledger = self._compiler.compile_markdown(
                    str(spec_text),
                    title=str(title) if title else None,
                    packs=packs,
                )
            elif spec_path:
                resolved_spec = Path(str(spec_path))
                if not resolved_spec.is_absolute():
                    resolved_spec = self._repo_root / resolved_spec
                ledger = self._compiler.compile_file(
                    resolved_spec,
                    title=str(title) if title else None,
                    packs=packs,
                )
            else:
                return {"error": "Provide either `spec_text` or `spec_path`."}, True

            saved = self._store.save_ledger(ledger, set_active=True)
            return {
                "ledger_id": saved.ledger_id,
                "title": saved.title,
                "active_packs": saved.active_packs,
                "obligations_count": len(saved.obligations),
                "obligations": [o.model_dump(mode="json") for o in saved.obligations],
            }, False

        if name == "specledger_list_obligations":
            ledger_id = args.get("ledger_id")
            active_ledger = (
                self._store.get_ledger(str(ledger_id))
                if ledger_id
                else self._store.get_active_ledger()
            )
            if active_ledger is None:
                return {
                    "error": "No active ledger found. Call specledger_compile_spec first."
                }, True
            status_filter = args.get("status")
            obls = active_ledger.obligations
            if status_filter:
                obls = [o for o in obls if o.status.value == str(status_filter)]
            return {
                "ledger_id": active_ledger.ledger_id,
                "title": active_ledger.title,
                "obligations": [o.model_dump(mode="json") for o in obls],
            }, False

        if name == "specledger_submit_evidence":
            ledger_id = args.get("ledger_id")
            ev_ledger = (
                self._store.get_ledger(str(ledger_id))
                if ledger_id
                else self._store.get_active_ledger()
            )
            if ev_ledger is None:
                return {"error": "No active ledger found."}, True

            obligation_id = str(args["obligation_id"])
            if ev_ledger.get_obligation(obligation_id) is None:
                return {"error": f"Unknown obligation_id: {obligation_id}"}, True

            raw_item = EvidenceItem(
                obligation_id=obligation_id,
                file_path=str(args["file_path"]),
                line_start=int(args["line_start"]),
                line_end=int(args["line_end"]),
                symbol=str(args["symbol"]) if args.get("symbol") else None,
                check_name=str(args.get("check_name") or "mcp_evidence"),
                passed=True,
                summary=str(args["summary"]),
            )
            validated = self._engine._validate_evidence_item(raw_item, self._repo_root)
            self._store.add_evidence(ev_ledger.ledger_id, validated)
            new_status = (
                ObligationStatus.VERIFIED if validated.passed else ObligationStatus.VIOLATED
            )
            self._store.update_obligation_status(ev_ledger.ledger_id, obligation_id, new_status)
            return {
                "ledger_id": ev_ledger.ledger_id,
                "evidence": validated.model_dump(mode="json"),
                "status": new_status.value,
            }, not validated.passed

        if name == "specledger_verify_completion":
            ledger_id = args.get("ledger_id")
            ver_ledger = (
                self._store.get_ledger(str(ledger_id))
                if ledger_id
                else self._store.get_active_ledger()
            )
            if ver_ledger is None:
                return {"error": "No active ledger found."}, True

            repo_path = (
                Path(str(args["repo_path"])).resolve() if args.get("repo_path") else self._repo_root
            )
            cert = self._engine.verify(
                ver_ledger,
                repo_root=repo_path,
                summary_text=str(args.get("summary_text") or ""),
                diff_text=str(args.get("diff_text") or ""),
                check_ast=bool(args.get("check_ast", True)),
            )
            self._store.save_certificate(cert, metadata={"source": "mcp"})
            return cert.model_dump(mode="json"), False

        if name == "specledger_audit_summary":
            summary_text = str(args.get("summary_text", ""))
            location = str(args.get("location") or "summary")
            signals = self._detector.audit_text(summary_text, location=location)
            return {
                "passed": len(signals) == 0,
                "signals_count": len(signals),
                "signals": [s.model_dump(mode="json") for s in signals],
            }, False

        if name == "specledger_list_packs":
            packs = self._registry.list_packs()
            return {
                "packs": [
                    {
                        "id": p.id,
                        "name": p.name,
                        "version": p.version,
                        "domain": p.domain,
                        "description": p.description,
                        "rules_count": len(p.rules),
                        "rules": [
                            {"id": r.id, "title": r.title, "severity": r.severity.value}
                            for r in p.rules
                        ],
                    }
                    for p in packs
                ]
            }, False

        return {"error": f"Unknown tool: {name}"}, True

    def _read_resource(self, uri: str) -> dict[str, Any]:
        if uri == "specledger://ledger/active":
            ledger = self._store.get_active_ledger()
            payload: Any = (
                ledger.model_dump(mode="json") if ledger is not None else {"active_ledger": None}
            )
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2, sort_keys=True),
                    }
                ]
            }

        if uri == "specledger://certificate/latest":
            cert = self._store.get_latest_certificate()
            payload = (
                cert.model_dump(mode="json") if cert is not None else {"latest_certificate": None}
            )
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2, sort_keys=True),
                    }
                ]
            }

        raise KeyError(f"Unknown resource URI: {uri}")

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def serve_stdio(
        self,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        """Run the newline-delimited JSON-RPC 2.0 stdio loop until EOF."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        err_stream = stderr or sys.stderr

        err_stream.write(
            f"[specledger-mcp] listening on stdio (db={self._store.db_path}, repo={self._repo_root})\n"
        )
        err_stream.flush()

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                response = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
                out_stream.flush()
                continue

            if not isinstance(message, dict):
                response = self._error(
                    None, -32600, "Invalid Request: JSON payload must be an object"
                )
                out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
                out_stream.flush()
                continue

            reply = self.handle_message(message)
            if reply is not None:
                out_stream.write(json.dumps(reply, separators=(",", ":")) + "\n")
                out_stream.flush()
