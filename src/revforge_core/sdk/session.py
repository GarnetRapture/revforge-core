"""RevForge Core High-Level SDK Analysis Session."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from revforge_core.binary.loader import BinaryLoader
from revforge_core.core.orchestrator import AnalysisOrchestrator
from revforge_core.core.workspace import Workspace
from revforge_core.ir.models import AnalysisRun

BADADDR = 0xFFFFFFFFFFFFFFFF


class AnalysisSession:
    """Session holding active database and analysis workspace context for SDK scripts."""

    _instance: Optional["AnalysisSession"] = None

    def __init__(self):
        self.workspace: Optional[Workspace] = None
        self.orchestrator: Optional[AnalysisOrchestrator] = None
        self.loader: Optional[BinaryLoader] = None
        self.run: Optional[AnalysisRun] = None

    @classmethod
    def get(cls) -> "AnalysisSession":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def open(self, target: str | Path) -> None:
        """Open a binary or workspace and bind it to the global session context."""
        path = Path(target)
        if path.is_dir() and (path / "manifest.json").exists():
            self.workspace = Workspace.open(path)
            self.run = self.workspace.run
            if self.run and Path(self.run.artifact.path).exists():
                self.loader = BinaryLoader(self.run.artifact.path)
        else:
            self.orchestrator = AnalysisOrchestrator(path)
            self.workspace = self.orchestrator.analyze()
            self.run = self.workspace.run
            self.loader = self.orchestrator.loader


def open_database(filepath: str | Path) -> AnalysisSession:
    """Open and analyze target binary or existing workspace."""
    session = AnalysisSession.get()
    session.open(filepath)
    return session
