"""Workspace directory lifecycle and storage manager."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from revforge_core.core.errors import ArtifactNotFoundError, ParsingError
from revforge_core.ir.models import AnalysisRun
from revforge_core.storage.jsonl_store import JSONLStore
from revforge_core.storage.sqlite_store import SQLiteStore


class Workspace:
    """Represents a persisted RevForge analysis workspace on disk."""

    def __init__(self, path: Path | str, run: Optional[AnalysisRun] = None):
        self.path = Path(path)
        self.manifest_path = self.path / "manifest.json"
        self.sqlite_path = self.path / "analysis.sqlite3"
        self.reports_dir = self.path / "reports"
        self.raw_dir = self.path / "raw"

        self.run: Optional[AnalysisRun] = run
        self._sqlite_store: Optional[SQLiteStore] = None

    @classmethod
    def create(cls, path: Path | str, run: AnalysisRun) -> "Workspace":
        """Initialize a new workspace and persist analysis run to both SQLite and JSONL."""
        ws = cls(path, run)
        ws.path.mkdir(parents=True, exist_ok=True)
        ws.reports_dir.mkdir(parents=True, exist_ok=True)
        ws.raw_dir.mkdir(parents=True, exist_ok=True)

        # 1. Save JSONL and manifest
        JSONLStore.save_analysis_run(ws.path, run)

        # 2. Save SQLite
        with SQLiteStore(ws.sqlite_path) as store:
            store.save_analysis_run(run)

        return ws

    @classmethod
    def open(cls, path: Path | str) -> "Workspace":
        """Open an existing workspace from disk."""
        target = Path(path)
        if not target.exists() or not target.is_dir():
            raise ArtifactNotFoundError(f"Workspace directory does not exist: {target}", path=target)

        manifest_file = target / "manifest.json"
        if not manifest_file.exists():
            raise ParsingError(f"Workspace manifest missing at {manifest_file}", path=manifest_file)

        run = AnalysisRun.model_validate_json(manifest_file.read_text(encoding="utf-8"))
        ws = cls(target, run)
        return ws

    def get_sqlite_store(self) -> SQLiteStore:
        """Get an active SQLiteStore connection for querying."""
        if self._sqlite_store is None:
            self._sqlite_store = SQLiteStore(self.sqlite_path)
        return self._sqlite_store

    def close(self) -> None:
        if self._sqlite_store is not None:
            self._sqlite_store.close()
            self._sqlite_store = None
