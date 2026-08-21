"""End-to-end tests for AnalysisOrchestrator pipeline and Workspace persistence."""

from pathlib import Path
import tempfile

from revforge_core.core.orchestrator import AnalysisOrchestrator
from revforge_core.core.workspace import Workspace

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_orchestrator_full_pipeline_pe():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = Path(tmpdir) / "sample_ws"
        orch = AnalysisOrchestrator(target)
        ws = orch.analyze(out_dir=out_path)

        assert ws.path.exists()
        assert (ws.path / "manifest.json").exists()
        assert ws.sqlite_path.exists()
        assert (ws.path / "functions.jsonl").exists()


        run = ws.run
        assert run is not None
        assert len(run.sections) > 0
        assert len(run.functions) > 0
        assert len(run.instructions) > 0
        assert len(run.strings) > 0

        # Test reloading from disk
        reloaded_ws = Workspace.open(out_path)
        assert reloaded_ws.run is not None
        assert reloaded_ws.run.artifact.id == run.artifact.id
        assert len(reloaded_ws.run.functions) == len(run.functions)


def test_orchestrator_full_pipeline_elf():
    target = FIXTURES_DIR / "elf_x86_64/sample"
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = Path(tmpdir) / "elf_ws"
        orch = AnalysisOrchestrator(target)
        ws = orch.analyze(out_dir=out_path)

        assert ws.path.exists()
        assert ws.run is not None
        assert len(ws.run.functions) > 0
