"""CLI query command for flexible natural/DSL queries."""

from __future__ import annotations

import typer

from revforge_core.cli.output import OutputFormatter
from revforge_core.core.workspace import Workspace
from revforge_core.query.engine import QueryEngine


def query_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    query_str: str = typer.Argument(..., help="Query expression (e.g. 'functions referencing string contains admin')"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """Execute high-level relation query or pathfinding over the workspace."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        engine = QueryEngine(ws)
        result = engine.execute(query_str)
        formatter.output(result)

    except Exception as e:
        formatter.print_error(f"Query failed: {e}")
        raise typer.Exit(1)
