"""Registry for built-in Python Obligation Packs and declarative JSON packs."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from specledger.packs.models import ObligationPack


def _default_repo_packs_dir() -> Path | None:
    """Locate the repo-level packs/ directory when running from a source/editable tree."""
    candidate = Path(__file__).resolve().parents[3] / "packs"
    if candidate.is_dir():
        return candidate
    return None


class PackRegistry:
    """Discovers, validates, and serves built-in and custom JSON Obligation Packs."""

    def __init__(
        self,
        *,
        extra_dirs: list[Path] | None = None,
        load_defaults: bool = True,
    ) -> None:
        self._packs: dict[str, ObligationPack] = {}
        if load_defaults:
            self._load_bundled_json_packs()
            repo_packs = _default_repo_packs_dir()
            if repo_packs is not None:
                self.load_directory(repo_packs)
        if extra_dirs:
            for directory in extra_dirs:
                self.load_directory(directory)

    def _load_bundled_json_packs(self) -> None:
        """Load JSON packs bundled inside the installed wheel (`specledger.packs.data`)."""
        try:
            data_dir = resources.files("specledger.packs").joinpath("data")
            if data_dir.is_dir():
                for entry in sorted(data_dir.iterdir(), key=lambda p: p.name):
                    if entry.name.endswith(".json"):
                        raw = entry.read_text(encoding="utf-8")
                        pack = ObligationPack.model_validate_json(raw)
                        self._packs[pack.id] = pack
        except (FileNotFoundError, ModuleNotFoundError):
            return

    def load_file(self, path: Path) -> ObligationPack:
        """Load and register a single declarative JSON pack file."""
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        pack = ObligationPack.model_validate(data)
        self._packs[pack.id] = pack
        return pack

    def load_directory(self, directory: Path) -> list[ObligationPack]:
        """Load all `*.json` pack definitions from a directory."""
        loaded: list[ObligationPack] = []
        if not directory.is_dir():
            return loaded
        for json_file in sorted(directory.glob("*.json")):
            loaded.append(self.load_file(json_file))
        return loaded

    def register_pack(self, pack: ObligationPack) -> None:
        """Programmatically register a Python-defined ObligationPack."""
        self._packs[pack.id] = pack

    def get(self, pack_id: str) -> ObligationPack:
        """Return a registered pack by ID or raise KeyError."""
        if pack_id not in self._packs:
            available = ", ".join(sorted(self._packs))
            raise KeyError(f"Unknown Obligation Pack {pack_id!r}. Available: {available}")
        return self._packs[pack_id]

    def has(self, pack_id: str) -> bool:
        """Return True if a pack ID is registered."""
        return pack_id in self._packs

    def list_packs(self) -> list[ObligationPack]:
        """Return all registered packs sorted by pack ID."""
        return [self._packs[key] for key in sorted(self._packs)]

    def pack_ids(self) -> list[str]:
        """Return sorted IDs of all registered packs."""
        return sorted(self._packs)


def get_default_registry(repo_root: Path | None = None) -> PackRegistry:
    """Create a PackRegistry populated with built-in packs plus optional repo-local packs."""
    extra_dirs: list[Path] = []
    if repo_root is not None:
        for candidate in (repo_root / "packs", repo_root / ".specledger" / "packs"):
            if candidate.is_dir():
                extra_dirs.append(candidate)
    return PackRegistry(extra_dirs=extra_dirs, load_defaults=True)
