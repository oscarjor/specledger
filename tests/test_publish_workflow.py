"""Tests validating CI, PyPI OIDC publishing workflow, action.yml, and packaging metadata."""

from __future__ import annotations

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_metadata_and_minimal_dependencies() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "specledger"
    assert project["version"] == "0.2.0"
    assert project["requires-python"] == ">=3.11"
    assert project["dependencies"] == ["pydantic>=2.6,<3.0"]
    assert data["project"]["optional-dependencies"]["mlx"] == ["mlx>=0.20", "mlx-lm>=0.20"]
    assert project["scripts"]["specledger"] == "specledger.cli:main"
    assert project["urls"]["Repository"] == "https://github.com/oscarjor/specledger"


def test_ci_and_publish_workflows_and_composite_action_exist() -> None:
    ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "ruff check" in ci_yml
    assert "ruff format --check" in ci_yml
    assert "mypy src" in ci_yml
    assert "pytest" in ci_yml
    assert '"3.11"' in ci_yml
    assert '"3.12"' in ci_yml

    pub_yml = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "id-token: write" in pub_yml
    assert "pypa/gh-action-pypi-publish@release/v1" in pub_yml
    assert "twine check --strict dist/*" in pub_yml
    assert "testpypi" in pub_yml

    action_yml = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in action_yml
    assert "pr-gate" in action_yml
    assert "GITHUB_STEP_SUMMARY" in action_yml
