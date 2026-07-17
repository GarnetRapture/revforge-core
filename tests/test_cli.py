import subprocess

def test_cli_help():
    """Ensure the CLI basic --help works without errors."""
    result = subprocess.run(["uv", "run", "revforge", "--help"], capture_output=True, text=True)
    assert result.returncode == 0
    assert "RevForge" in result.stdout
