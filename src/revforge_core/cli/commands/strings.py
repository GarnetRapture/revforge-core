"""CLI strings command for listing and searching extracted strings."""

from __future__ import annotations

from typing import Optional
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.workspace import Workspace


def strings_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    contains: Optional[str] = typer.Option(None, "--contains", "-c", help="Substring filter"),
    encoding: Optional[str] = typer.Option(None, "--encoding", "-e", help="Encoding filter (utf-8, utf-16le)"),
    limit: int = typer.Option(100, "--limit", "-n", help="Maximum entries to display"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """List extracted strings from workspace with optional filters."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        run = ws.run
        assert run is not None

        filtered = list(run.strings.values())
        if contains:
            filtered = [s for s in filtered if contains.lower() in s.text.lower()]
        if encoding:
            filtered = [s for s in filtered if encoding.lower() in s.encoding.lower()]

        filtered = filtered[:limit]

        if json_out:
            formatter.output([s.model_dump() for s in filtered])
        else:
            table = OutputFormatter.create_table("Extracted Strings", ["Address (VA)", "RVA", "Encoding", "Length", "Text"])
            for s in filtered:
                clean_text = s.text.replace("\n", "\\n").replace("\r", "\\r")
                table.add_row(hex(s.va), hex(s.rva), s.encoding, str(s.length), clean_text)
            formatter.output(table)
            console.print(f"[dim]Showing {len(filtered)} strings (total: {len(run.strings)})[/dim]")

    except Exception as e:
        formatter.print_error(f"Strings command failed: {e}")
        raise typer.Exit(1)
