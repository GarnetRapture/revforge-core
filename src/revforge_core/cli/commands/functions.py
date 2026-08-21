"""CLI functions command for listing recovered functions."""

from __future__ import annotations

from typing import Optional
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.workspace import Workspace


def functions_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    name_filter: Optional[str] = typer.Option(None, "--name", "-n", help="Filter by function name"),
    min_size: int = typer.Option(0, "--min-size", help="Minimum function size in bytes"),
    limit: int = typer.Option(100, "--limit", help="Maximum functions to display"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """List recovered functions with entry VA, block counts, and call links."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        run = ws.run
        assert run is not None

        filtered = list(run.functions.values())
        if name_filter:
            filtered = [f for f in filtered if name_filter.lower() in f.name.lower()]
        if min_size > 0:
            filtered = [f for f in filtered if f.size_bytes >= min_size]

        filtered = sorted(filtered, key=lambda f: f.entry_va)[:limit]

        if json_out:
            formatter.output([f.model_dump() for f in filtered])
        else:
            table = OutputFormatter.create_table(
                "Recovered Functions",
                ["Name", "Entry VA", "RVA", "Size (Bytes)", "Blocks", "Callers", "Callees", "Confidence"],
            )
            for f in filtered:
                table.add_row(
                    f.name,
                    hex(f.entry_va),
                    hex(f.entry_rva),
                    str(f.size_bytes),
                    str(len(f.basic_block_ids)),
                    str(len(f.caller_ids)),
                    str(len(f.callee_ids)),
                    f.confidence.value,
                )
            formatter.output(table)
            console.print(f"[dim]Showing {len(filtered)} functions (total: {len(run.functions)})[/dim]")

    except Exception as e:
        formatter.print_error(f"Functions command failed: {e}")
        raise typer.Exit(1)
