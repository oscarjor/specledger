"""End-to-end subprocess JSON-RPC 2.0 stdio tests for the SpecLedger MCP server."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any


def _rpc_session(
    requests: list[dict[str, Any]],
    *,
    db_path: Path,
    repo_root: Path,
) -> list[dict[str, Any]]:
    """Spawn a real `specledger mcp serve` subprocess and exchange newline-delimited JSON-RPC."""
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "specledger.cli",
            "mcp",
            "serve",
            "--db",
            str(db_path),
            "--repo",
            str(repo_root),
        ],
        input=stdin_payload,
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    # stdout must be strictly valid JSON-RPC lines (diagnostics go only to stderr).
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def test_mcp_stdio_all_tools_resources_and_restart_persistence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "service.py").write_text(
        "def compute_fee(amount: int) -> int:\n"
        "    if amount < 0:\n"
        "        raise ValueError('negative amount')\n"
        "    return max(1, amount // 100)\n",
        encoding="utf-8",
    )
    db_path = tmp_path / ".specledger" / "ledger.db"

    # Session 1: initialize -> list tools/resources -> list packs -> compile spec -> submit evidence -> verify -> audit summary
    session1_requests: list[dict[str, Any]] = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "specledger_list_packs", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "specledger_compile_spec",
                "arguments": {
                    "title": "Fee Engine",
                    "spec_text": "# Fee Engine\n## Requirements\n- Implement `compute_fee` that MUST reject negative amounts.\n",
                    "packs": ["python-strict"],
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "specledger_list_obligations", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "specledger_submit_evidence",
                "arguments": {
                    "obligation_id": "OBL-001",
                    "file_path": "service.py",
                    "line_start": 1,
                    "line_end": 4,
                    "symbol": "compute_fee",
                    "summary": "compute_fee validates non-negative amounts",
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "specledger_verify_completion",
                "arguments": {"summary_text": "Implemented compute_fee with explicit validation."},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "specledger_audit_summary",
                "arguments": {"summary_text": "For simplicity, skipped edge cases for now."},
            },
        },
    ]

    responses1 = _rpc_session(session1_requests, db_path=db_path, repo_root=repo)
    by_id = {r["id"]: r for r in responses1}

    assert by_id[1]["result"]["protocolVersion"] == "2025-03-26"
    assert by_id[2]["result"] == {}

    tool_names = {t["name"] for t in by_id[3]["result"]["tools"]}
    assert tool_names == {
        "specledger_compile_spec",
        "specledger_list_obligations",
        "specledger_submit_evidence",
        "specledger_verify_completion",
        "specledger_audit_summary",
        "specledger_list_packs",
    }

    resource_uris = {r["uri"] for r in by_id[4]["result"]["resources"]}
    assert resource_uris == {
        "specledger://ledger/active",
        "specledger://certificate/latest",
    }

    packs_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert len(packs_payload["packs"]) >= 5

    compile_payload = json.loads(by_id[6]["result"]["content"][0]["text"])
    ledger_id = compile_payload["ledger_id"]
    assert compile_payload["obligations_count"] == 7

    obls_payload = json.loads(by_id[7]["result"]["content"][0]["text"])
    assert len(obls_payload["obligations"]) == 7

    ev_payload = json.loads(by_id[8]["result"]["content"][0]["text"])
    assert ev_payload["status"] == "VERIFIED"
    assert len(ev_payload["evidence"]["snippet_hash"]) == 64

    verify_payload = json.loads(by_id[9]["result"]["content"][0]["text"])
    assert verify_payload["verdict"] == "PASS"
    cert_hash = verify_payload["certificate_hash"]
    assert len(cert_hash) == 64

    audit_payload = json.loads(by_id[10]["result"]["content"][0]["text"])
    assert audit_payload["passed"] is False
    assert audit_payload["signals_count"] >= 1

    # Session 2: brand new subprocess reading persisted SQLite resources after restart!
    session2_requests: list[dict[str, Any]] = [
        {
            "jsonrpc": "2.0",
            "id": 100,
            "method": "resources/read",
            "params": {"uri": "specledger://ledger/active"},
        },
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "resources/read",
            "params": {"uri": "specledger://certificate/latest"},
        },
    ]
    responses2 = _rpc_session(session2_requests, db_path=db_path, repo_root=repo)
    by_id2 = {r["id"]: r for r in responses2}

    active_ledger = json.loads(by_id2[100]["result"]["contents"][0]["text"])
    latest_cert = json.loads(by_id2[101]["result"]["contents"][0]["text"])
    assert active_ledger["ledger_id"] == ledger_id
    assert latest_cert["certificate_hash"] == cert_hash
    assert latest_cert["verdict"] == "PASS"


def test_mcp_server_in_process_error_handling_and_stdio_loop(tmp_path: Path) -> None:
    import io

    from specledger.mcp.server import SpecLedgerMCPServer

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("def run_job() -> int:\n    return 1\n", encoding="utf-8")

    server = SpecLedgerMCPServer(db_path=tmp_path / "mcp.db", repo_root=repo)
    try:
        # Unknown method
        unknown = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "nope"})
        assert unknown is not None
        assert unknown["error"]["code"] == -32601

        # Missing active ledger returns tool error
        empty_list = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "specledger_list_obligations", "arguments": {}},
            }
        )
        assert empty_list is not None
        assert empty_list["result"]["isError"] is True

        # Compile, submit, verify, read resources via serve_stdio with parse error recovery
        stdin_buf = io.StringIO(
            "not-json\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "specledger_compile_spec",
                        "arguments": {
                            "spec_text": "# Job\n- Implement `run_job` that MUST succeed.\n"
                        },
                    },
                }
            )
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "specledger_submit_evidence",
                        "arguments": {
                            "obligation_id": "OBL-001",
                            "file_path": "mod.py",
                            "line_start": 1,
                            "line_end": 2,
                            "summary": "run_job implemented",
                        },
                    },
                }
            )
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "specledger_verify_completion",
                        "arguments": {"summary_text": "All done."},
                    },
                }
            )
            + "\n"
            + json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "resources/read",
                    "params": {"uri": "specledger://certificate/latest"},
                }
            )
            + "\n"
        )
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf, stderr=stderr_buf)

        replies = [json.loads(ln) for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
        assert replies[0]["error"]["code"] == -32700
        verify_body = json.loads(replies[3]["result"]["content"][0]["text"])
        assert verify_body["verdict"] == "PASS"
        cert_resource = json.loads(replies[4]["result"]["contents"][0]["text"])
        assert cert_resource["verdict"] == "PASS"
    finally:
        server.close()
