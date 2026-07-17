import typer
import sys
from typing import Optional

from revforge_core.core.mapper import MemoryMapper
from revforge_core.core.analyzer import FastAnalyzer
from revforge_core.core.extractor import StringExtractor
from revforge_core.viz.tui_app import RevForgeTUI

app = typer.Typer(help="RevForge Core - Enterprise Reverse Engineering Analyzer (V4)")


@app.command()
def analyze(
    filepath: str = typer.Argument(..., help="Path to the binary file to analyze"),
) -> None:
    """
    Performs fast headless static analysis on the specified binary.
    """
    typer.echo(f"[revforge] Starting fast headless analysis on: {filepath}")
    
    try:
        mapper = MemoryMapper(filepath)
        analyzer = FastAnalyzer(mapper)
        extractor = StringExtractor(mapper)
        
        analyzer.analyze()
        analyzer.build_xrefs()
        extractor.extract()
        
        info = mapper.get_binary_info()
        typer.echo("\n--- Binary Info ---")
        for k, v in info.items():
            typer.echo(f"{k}: {v}")
            
        typer.echo(f"\nDisassembled {len(analyzer.instructions)} instructions.")
        typer.echo(f"Discovered {len(analyzer.functions)} function entry points.")
        typer.echo(f"Extracted {len(extractor.strings)} strings.")
        
    except Exception as e:
        typer.echo(f"[revforge] Analysis failed: {str(e)}", err=True)
        sys.exit(1)


@app.command()
def tui(
    filepath: str = typer.Argument(..., help="Path to the binary file to open in TUI")
) -> None:
    """
    Launches the enterprise interactive Terminal User Interface (TUI).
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
