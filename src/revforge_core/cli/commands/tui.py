"""CLI tui command for interactive terminal workspace exploration."""

from __future__ import annotations

import typer

from revforge_core.cli.output import console
from revforge_core.core.workspace import Workspace
from revforge_core.viz.tui_app import RevForgeTUIApp


def tui_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory to open"),
) -> None:
    """Launch interactive terminal user interface (TUI) to explore the workspace."""
    try:
        ws = Workspace.open(workspace_path)
        app = RevForgeTUIApp(ws)
        app.run()
    except Exception as e:
        console.print(f"[bold red]Failed to launch TUI:[/bold red] {e}")
        raise typer.Exit(1)
