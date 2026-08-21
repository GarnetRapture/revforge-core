"""CLI xrefs command for querying cross-references."""

from __future__ import annotations

from typing import Optional
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.workspace import Workspace


def xrefs_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    to_entity: Optional[str] = typer.Option(None, "--to", help="Target entity ID or address"),
    from_entity: Optional[str] = typer.Option(None, "--from", help="Source entity ID or address"),
    address: Optional[str] = typer.Option(None, "--address", "-a", help="Hex or decimal address to find xrefs for"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """Query typed cross-references pointing to or originating from an entity or address."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        run = ws.run
        assert run is not None

        matched_refs = list(run.references.values())

        if address:
            addr_val = int(address, 0)
            matched_refs = [r for r in matched_refs if r.to_va == addr_val or r.from_va == addr_val]
        if to_entity:
            matched_refs = [r for r in matched_refs if to_entity in r.to_id]
        if from_entity:
            matched_refs = [r for r in matched_refs if from_entity in r.from_id]

        if json_out:
            formatter.output([r.model_dump() for r in matched_refs])
        else:
            table = OutputFormatter.create_table(
                "Cross References (XREFs)",
                ["Type", "From VA", "From Entity", "To VA", "To Entity"],
            )
            for r in matched_refs[:100]:
                table.add_row(
                    r.ref_type.value.upper(),
                    hex(r.from_va),
                    r.from_id,
                    hex(r.to_va),
                    r.to_id,
                )
            formatter.output(table)
            console.print(f"[dim]Showing {min(len(matched_refs), 100)} of {len(matched_refs)} matching references[/dim]")

    except Exception as e:
        formatter.print_error(f"XREFs command failed: {e}")
        raise typer.Exit(1)
