"""Integration tests for all RevForge CLI subcommands."""

from pathlib import Path
import tempfile
from typer.testing import CliRunner

from revforge_core.cli.app import app

runner = CliRunner()
FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_cli_identify():
    target = str(FIXTURES_DIR / "elf_x86_64/sample")
    result = runner.invoke(app, ["identify", target])
    assert result.exit_code == 0
    assert "Binary Identification" in result.stdout
    assert "ELF" in result.stdout

    # Test --json flag
    result_json = runner.invoke(app, ["identify", target, "--json"])
    assert result_json.exit_code == 0
    assert '"format": "elf"' in result_json.stdout


def test_cli_analyze_verify_query_export():
    target = str(FIXTURES_DIR / "pe_x86_64/sample.exe")
    with tempfile.TemporaryDirectory() as tmpdir:
        ws_dir = str(Path(tmpdir) / "test_ws")

        # 1. Analyze
        res_analyze = runner.invoke(app, ["analyze", target, "--out", ws_dir])
        assert res_analyze.exit_code == 0
        assert "Analysis complete!" in res_analyze.stdout

        # 2. Verify
        res_verify = runner.invoke(app, ["verify", ws_dir])
        assert res_verify.exit_code == 0
        assert "passed all integrity and consistency checks" in res_verify.stdout

        # 3. Query
        res_query = runner.invoke(app, ["query", ws_dir, "functions"])
        assert res_query.exit_code == 0

        # 4. Functions
        res_funcs = runner.invoke(app, ["functions", ws_dir])
        assert res_funcs.exit_code == 0
        assert "Recovered Functions" in res_funcs.stdout

        # 5. Strings
        res_strings = runner.invoke(app, ["strings", ws_dir])
        assert res_strings.exit_code == 0
        assert "Extracted Strings" in res_strings.stdout

        # 6. Xrefs
        res_xrefs = runner.invoke(app, ["xrefs", ws_dir])
        assert res_xrefs.exit_code == 0

        # 7. Export
        res_export = runner.invoke(app, ["export", ws_dir, "--format", "jsonl"])
        assert res_export.exit_code == 0
        assert "Successfully exported JSONL streams" in res_export.stdout


def test_cli_diff():
    target = str(FIXTURES_DIR / "pe_x86_64/sample.exe")
    result = runner.invoke(app, ["diff", target, target])
    assert result.exit_code == 0
    assert "Binary Diff" in result.stdout
