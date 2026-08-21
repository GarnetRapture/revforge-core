"""CLI inspect command for detailed inspection of specific entities."""

from __future__ import annotations

import typer

from revforge_core.cli.output import OutputFormatter
from revforge_core.core.workspace import Workspace
from revforge_core.query.engine import QueryEngine


def inspect_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    entity_id: str = typer.Argument(..., help="Entity ID to inspect (e.g. function:artifact:...:0x1000)"),
    with_evidence: bool = typer.Option(True, "--with-evidence/--no-evidence", help="Include justification evidence"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """Inspect detailed structure, basic blocks, and evidence for a specific entity ID."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        engine = QueryEngine(ws)
        result = engine.inspect_entity(entity_id, with_evidence=with_evidence)

        if not result:
            formatter.print_error(f"Entity not found: {entity_id}")
            raise typer.Exit(1)

        formatter.output(result)

    except Exception as e:
        formatter.print_error(f"Inspect failed: {e}")
        raise typer.Exit(1)
