"""Tests for SpecLedger hooks (git pre-commit, Claude Stop) and CLI commands."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from specledger.cli import main as cli_main
from specledger.hooks.installer import PRE_COMMIT_START, install_hook


def test_cli_demo_succeeds(capsys: object) -> None:
    rc = cli_main(["demo"])
    assert rc == 0


def test_claude_stop_hook_blocks_satisficing_with_exit_2_and_passes_clean(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "worker.py").write_text(
        "def process_item(x: int) -> int:\n    return x * 2\n",
        encoding="utf-8",
    )
    spec = repo / "SPEC.md"
    spec.write_text(
        "# Worker\n## Requirements\n- Implement `process_item` that MUST double inputs.\n",
        encoding="utf-8",
    )
    db_path = repo / ".specledger" / "ledger.db"

    assert (
        cli_main(
            [
                "init",
                "--spec",
                str(spec),
                "--pack",
                "python-strict",
                "--repo",
                str(repo),
                "--db",
                str(db_path),
            ]
        )
        == 0
    )
    assert cli_main(["status", "--repo", str(repo), "--db", str(db_path)]) == 0

    # Stop hook with rationalization & missing evidence -> exit code 2 (BLOCK)
    stop_payload_bad = json.dumps(
        {"last_assistant_message": "Done! For simplicity, skipped edge cases for now."}
    )
    proc_block = subprocess.run(
        [
            sys.executable,
            "-m",
            "specledger.cli",
            "hook",
            "check",
            "--repo",
            str(repo),
            "--db",
            str(db_path),
            "--claude-stop-stdin",
        ],
        input=stop_payload_bad,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_block.returncode == 2
    assert "SpecLedger BLOCK" in proc_block.stderr

    # Attach valid evidence via evidence JSON and run pr-gate -> exit code 0 (PASS)
    ev_file = repo / "evidence.json"
    ev_file.write_text(
        json.dumps(
            [
                {
                    "obligation_id": "OBL-001",
                    "file_path": "worker.py",
                    "line_start": 1,
                    "line_end": 2,
                    "symbol": "process_item",
                    "summary": "process_item doubles input cleanly",
                }
            ]
        ),
        encoding="utf-8",
    )
    comment_out = repo / "cert.md"
    rc_gate = cli_main(
        [
            "pr-gate",
            "--spec",
            str(spec),
            "--repo",
            str(repo),
            "--pack",
            "python-strict",
            "--evidence-file",
            str(ev_file),
            "--comment-out",
            str(comment_out),
        ]
    )
    assert rc_gate == 0
    assert comment_out.is_file()
    assert "PASS" in comment_out.read_text(encoding="utf-8")

    # Clean hook check without DB (baseline guard) -> exit 0 on clean summary, exit 2 on rationalization
    stop_payload_clean = json.dumps(
        {"last_assistant_message": "Implemented process_item cleanly and verified tests."}
    )
    proc_pass = subprocess.run(
        [
            sys.executable,
            "-m",
            "specledger.cli",
            "hook",
            "check",
            "--repo",
            str(repo),
            "--db",
            str(tmp_path / "nonexistent.db"),
            "--claude-stop-stdin",
        ],
        input=stop_payload_clean,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pass.returncode == 0
    assert "SpecLedger PASS" in proc_pass.stdout


def test_git_pre_commit_hook_installation_is_idempotent_and_executable(tmp_path: Path) -> None:
    repo = tmp_path / "git_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)

    _, written1 = install_hook("git-pre-commit", repo_root=repo)
    _, written2 = install_hook("git-pre-commit", repo_root=repo)

    assert written1 is not None
    assert written1 == written2
    content = written1.read_text(encoding="utf-8")
    assert content.count(PRE_COMMIT_START) == 1
    assert os.access(written1, os.X_OK)


def test_hook_install_renders_configs_without_mutating_home(tmp_path: Path) -> None:
    for target in ("claude-code", "cursor", "codex", "gemini-cli", "github-action"):
        rendered, written = install_hook(target, repo_root=tmp_path)  # type: ignore[arg-type]
        assert written is None
        assert "specledger" in rendered

    explicit_out = tmp_path / "claude-config.json"
    rendered, written = install_hook("claude-code", repo_root=tmp_path, output_path=explicit_out)
    assert written == explicit_out
    assert explicit_out.is_file()
    parsed = json.loads(explicit_out.read_text(encoding="utf-8"))
    assert "specledger" in parsed["mcpServers"]


def test_in_process_hook_runner_and_cli_verify_packs_benchmark(tmp_path: Path) -> None:
    from specledger.hooks.runner import extract_summary_from_hook_payload, run_hook_check

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8"
    )
    spec = repo / "SPEC.md"
    spec.write_text(
        "# Greet\n## Requirements\n- Implement `greet` that MUST return greeting.\n",
        encoding="utf-8",
    )
    db_path = repo / ".specledger" / "ledger.db"
    ev_file = repo / "ev.json"
    ev_file.write_text(
        json.dumps(
            [
                {
                    "obligation_id": "OBL-001",
                    "file_path": "app.py",
                    "line_start": 1,
                    "line_end": 2,
                    "symbol": "greet",
                    "summary": "greet returns greeting",
                }
            ]
        ),
        encoding="utf-8",
    )

    assert cli_main(["packs", "list", "--repo", str(repo)]) == 0
    assert cli_main(["packs", "list", "--repo", str(repo), "--json"]) == 0
    assert (
        cli_main(
            [
                "init",
                "--spec",
                str(spec),
                "--pack",
                "python-strict",
                "--repo",
                str(repo),
                "--db",
                str(db_path),
            ]
        )
        == 0
    )
    assert cli_main(["status", "--repo", str(repo), "--db", str(db_path), "--json"]) == 0

    # Verify CLI without evidence -> BLOCK (exit 2), then with evidence -> PASS (exit 0)
    assert cli_main(["verify", "--repo", str(repo), "--db", str(db_path)]) == 2
    assert (
        cli_main(
            [
                "verify",
                "--repo",
                str(repo),
                "--db",
                str(db_path),
                "--evidence-file",
                str(ev_file),
                "--json",
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "verify",
                "--repo",
                str(repo),
                "--db",
                str(db_path),
                "--evidence-file",
                str(ev_file),
                "--markdown",
            ]
        )
        == 0
    )

    # In-process hook runner checks
    summary, diff = extract_summary_from_hook_payload(
        json.dumps({"last_assistant_message": "Done", "tool_input": {"new_string": "x = 1"}})
    )
    assert summary == "Done"
    assert "+x = 1" in diff

    blocked = run_hook_check(
        repo_root=repo,
        db_path=db_path,
        claude_stop_payload=json.dumps(
            {"last_assistant_message": "For simplicity, skipped edge cases."}
        ),
    )
    assert blocked.exit_code == 2
    assert blocked.verdict == "BLOCK"

    passed = run_hook_check(
        repo_root=repo,
        db_path=tmp_path / "missing.db",
        claude_stop_payload=json.dumps(
            {"last_assistant_message": "All requirements satisfied cleanly."}
        ),
    )
    assert passed.exit_code == 0
    assert passed.verdict == "PASS"

    # CLI benchmark run
    out_json = tmp_path / "b.json"
    out_svg = tmp_path / "b.svg"
    assert cli_main(["benchmark", "run", "--out", str(out_json), "--chart", str(out_svg)]) == 0
    assert out_json.is_file() and out_svg.is_file()
