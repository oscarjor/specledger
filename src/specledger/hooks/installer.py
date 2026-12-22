"""Idempotent hook installer and client config generator for SpecLedger."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Literal

HookTarget = Literal[
    "claude-code",
    "cursor",
    "codex",
    "gemini-cli",
    "git-pre-commit",
    "github-action",
]

PRE_COMMIT_START = "# >>> specledger-pre-commit >>>"
PRE_COMMIT_END = "# <<< specledger-pre-commit <<<"

PRE_COMMIT_SNIPPET = f"""{PRE_COMMIT_START}
specledger hook check --repo "$(git rev-parse --show-toplevel)" --staged
{PRE_COMMIT_END}
"""


def render_hook_config(target: HookTarget) -> str:
    """Render ready-to-paste integration config for the requested AI client or CI system."""
    if target == "claude-code":
        return json.dumps(
            {
                "mcpServers": {
                    "specledger": {
                        "command": "specledger",
                        "args": ["mcp", "serve"],
                    }
                },
                "hooks": {
                    "Stop": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "specledger hook check --claude-stop-stdin",
                                }
                            ]
                        }
                    ]
                },
            },
            indent=2,
        )

    if target == "cursor":
        return json.dumps(
            {
                "mcpServers": {
                    "specledger": {
                        "command": "specledger",
                        "args": ["mcp", "serve"],
                    }
                }
            },
            indent=2,
        )

    if target == "codex":
        return '[mcp_servers.specledger]\ncommand = "specledger"\nargs = ["mcp", "serve"]\n'

    if target == "gemini-cli":
        return json.dumps(
            {
                "mcpServers": {
                    "specledger": {
                        "command": "specledger",
                        "args": ["mcp", "serve"],
                    }
                },
                "hooks": {
                    "AfterAgent": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "specledger hook check --claude-stop-stdin",
                                }
                            ]
                        }
                    ]
                },
            },
            indent=2,
        )

    if target == "github-action":
        return (
            "name: SpecLedger PR Gate\n"
            "on: [pull_request]\n"
            "jobs:\n"
            "  specledger:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: oscarjor/specledger@v0.2.0\n"
            "        with:\n"
            "          spec: SPEC.md\n"
            "          packs: python-strict,api-security,agent-hygiene\n"
        )

    return f"#!/usr/bin/env bash\nset -euo pipefail\n\n{PRE_COMMIT_SNIPPET}"


def install_git_pre_commit(repo_root: Path, output_path: Path | None = None) -> Path:
    """Install or idempotently update `.git/hooks/pre-commit` for SpecLedger."""
    if output_path is not None:
        hook_file = output_path
    else:
        git_dir = repo_root / ".git"
        if git_dir.is_file():
            # Worktree `.git` file pointing to gitdir
            raw = git_dir.read_text(encoding="utf-8").strip()
            if raw.startswith("gitdir:"):
                git_dir = (repo_root / raw[len("gitdir:") :].strip()).resolve()
        hook_file = git_dir / "hooks" / "pre-commit"

    hook_file.parent.mkdir(parents=True, exist_ok=True)
    if hook_file.exists():
        existing = hook_file.read_text(encoding="utf-8")
        if PRE_COMMIT_START in existing and PRE_COMMIT_END in existing:
            start_idx = existing.index(PRE_COMMIT_START)
            end_idx = existing.index(PRE_COMMIT_END) + len(PRE_COMMIT_END)
            updated = existing[:start_idx] + PRE_COMMIT_SNIPPET.rstrip("\n") + existing[end_idx:]
        else:
            separator = "\n" if existing.endswith("\n") else "\n\n"
            updated = existing + separator + PRE_COMMIT_SNIPPET
    else:
        updated = render_hook_config("git-pre-commit")

    hook_file.write_text(updated, encoding="utf-8")
    current_mode = hook_file.stat().st_mode
    hook_file.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_file


def install_hook(
    target: HookTarget,
    *,
    repo_root: Path | None = None,
    output_path: Path | None = None,
) -> tuple[str, Path | None]:
    """Install a git pre-commit hook or render/write client config without mutating globals."""
    if target == "git-pre-commit":
        root = (repo_root or Path.cwd()).resolve()
        written = install_git_pre_commit(root, output_path=output_path)
        return render_hook_config(target), written

    rendered = render_hook_config(target)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            rendered + ("\n" if not rendered.endswith("\n") else ""), encoding="utf-8"
        )
        return rendered, output_path

    return rendered, None
