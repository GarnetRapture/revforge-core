"""Tests for QueryEngine, IRDiffEngine, and WorkspaceValidator."""

from pathlib import Path
import tempfile

from revforge_core.core.orchestrator import AnalysisOrchestrator
from revforge_core.diff.ir_diff import IRDiffEngine
from revforge_core.query.engine import QueryEngine
from revforge_core.verify.validators import WorkspaceValidator

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_query_and_graph_engine():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    with tempfile.TemporaryDirectory() as tmpdir:
        ws = AnalysisOrchestrator(target).analyze(out_dir=Path(tmpdir) / "ws")
        engine = QueryEngine(ws)

        # 1. Query all functions
        res_fn = engine.execute("functions")
        assert res_fn["count"] > 0

        # 2. Query all strings
        res_str = engine.execute("strings")
        assert res_str["count"] > 0

        # 3. Path query
        fn_ids = list(ws.run.functions.keys())
        if len(fn_ids) >= 2:
            res_path = engine.execute(f"path from {fn_ids[0]} to {fn_ids[1]}")
            assert "path" in res_path

        # 4. Entity inspect
        inspected = engine.inspect_entity(fn_ids[0])
        assert inspected is not None
        assert inspected["id"] == fn_ids[0]


def test_ir_diff_engine():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    with tempfile.TemporaryDirectory() as tmpdir:
        ws1 = AnalysisOrchestrator(target).analyze(out_dir=Path(tmpdir) / "ws1")
        ws2 = AnalysisOrchestrator(target).analyze(out_dir=Path(tmpdir) / "ws2")

        diff_res = IRDiffEngine.diff(ws1.run, ws2.run)
        # Identical runs should produce zero added/removed/modified functions
        assert len(diff_res.added_functions) == 0
        assert len(diff_res.removed_functions) == 0
        assert len(diff_res.modified_functions) == 0


def test_workspace_validator():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    with tempfile.TemporaryDirectory() as tmpdir:
        ws = AnalysisOrchestrator(target).analyze(out_dir=Path(tmpdir) / "ws")
        validator = WorkspaceValidator(ws)
        result = validator.validate()

        assert result.is_valid is True
        assert result.entities_count["functions"] > 0
