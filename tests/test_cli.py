from typer.testing import CliRunner
from revforge_core.cli.app import app

runner = CliRunner()


def test_cli_help():
    """Ensure the CLI basic --help works without errors."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "RevForge" in result.stdout

