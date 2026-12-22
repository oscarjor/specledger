"""Plug-and-play hook runner and installer for AI coding agents and git."""

from specledger.hooks.installer import (
    HookTarget,
    install_git_pre_commit,
    install_hook,
    render_hook_config,
)
from specledger.hooks.runner import (
    HookCheckResult,
    extract_summary_from_hook_payload,
    get_staged_git_diff,
    run_hook_check,
)

__all__ = [
    "HookCheckResult",
    "HookTarget",
    "extract_summary_from_hook_payload",
    "get_staged_git_diff",
    "install_git_pre_commit",
    "install_hook",
    "render_hook_config",
    "run_hook_check",
]
