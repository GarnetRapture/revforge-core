"""CLI verify command for workspace consistency checks."""

from __future__ import annotations

import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.workspace import Workspace
from revforge_core.verify.validators import WorkspaceValidator


def verify_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory to verify"),
    json_out: bool = typer.Option(False, "--json", help="Output verification result as JSON"),
) -> None:
    """Validate consistency, boundary alignment, and reference integrity of a workspace."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        validator = WorkspaceValidator(ws)
        result = validator.validate()

        if json_out:
            formatter.output({
                "is_valid": result.is_valid,
                "warnings_count": len(result.warnings),
                "warnings": result.warnings,
                "entities": result.entities_count,
            })
        else:
            if result.is_valid:
                console.print("[bold green][PASS] Workspace passed all integrity and consistency checks.[/bold green]")
            else:
                console.print(f"[bold yellow][WARN] Workspace completed with {len(result.warnings)} warnings:[/bold yellow]")
                for w in result.warnings:
                    console.print(f"  - {w}")


            table = OutputFormatter.create_table("Verified Entity Counts", ["Entity", "Count"])
            for k, v in result.entities_count.items():
                table.add_row(k.capitalize(), f"{v:,}")
            formatter.output(table)

    except Exception as e:
        formatter.print_error(f"Verification failed: {e}")
        raise typer.Exit(1)
