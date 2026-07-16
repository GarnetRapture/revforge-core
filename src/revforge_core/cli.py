import typer
import sys
from typing import Optional

from revforge_core.core.analyzer import BinaryAnalyzer
from revforge_core.viz.tui_app import RevForgeTUI

app = typer.Typer(help="RevForge Core - Enterprise Reverse Engineering Analyzer")


@app.command()
def analyze(
    filepath: str = typer.Argument(..., help="Path to the binary file to analyze"),
    output: Optional[str] = typer.Option(None, "--out", "-o", help="Output directory for reports")
) -> None:
    """
    Performs headless static analysis on the specified binary and prints basic info.
    """
    typer.echo(f"[revforge] Starting headless analysis on: {filepath}")
    
    try:
        analyzer = BinaryAnalyzer(filepath)
        analyzer.analyze()
        
        info = analyzer.get_binary_info()
        typer.echo("\n--- Analysis Report ---")
        for k, v in info.items():
            typer.echo(f"{k}: {v}")
            
        funcs = analyzer.get_functions()
        typer.echo(f"\nDiscovered {len(funcs)} functions.")
        
    except Exception as e:
        typer.echo(f"[revforge] Analysis failed: {str(e)}", err=True)
        sys.exit(1)


@app.command()
def tui(
    filepath: str = typer.Argument(..., help="Path to the binary file to open in TUI")
) -> None:
    """
    Launches the interactive Terminal User Interface (TUI) for binary analysis.
    """
    try:
        tui_app = RevForgeTUI(filepath)
        tui_app.run()
    except Exception as e:
        typer.echo(f"[revforge] TUI launch failed: {str(e)}", err=True)
        sys.exit(1)


def main() -> None:
    """
    Main entry point for the CLI.
    """
    app()


if __name__ == "__main__":
    main()
