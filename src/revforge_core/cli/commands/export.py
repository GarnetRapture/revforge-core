"""CLI export command for exporting workspaces to external formats."""

from __future__ import annotations

from pathlib import Path
from typing import Optional
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.workspace import Workspace
from revforge_core.storage.jsonl_store import JSONLStore


def export_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    out_dir: Optional[str] = typer.Option(None, "--out", "-o", help="Target export directory (default: workspace)"),
    fmt: str = typer.Option("jsonl", "--format", "-f", help="Export format (jsonl, json)"),
    json_out: bool = typer.Option(False, "--json", help="Output summary as JSON"),
) -> None:
    """Export workspace entities to JSONL streams or monolithic JSON."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        run = ws.run
        assert run is not None

        target = Path(out_dir) if out_dir else ws.path

        if fmt.lower() == "jsonl":
            counts = JSONLStore.save_analysis_run(target, run)
            if json_out:
                formatter.output({"status": "success", "format": "jsonl", "counts": counts, "path": str(target)})
            else:
                console.print(f"[bold green]Successfully exported JSONL streams to: {target}[/bold green]")
                for k, v in counts.items():
                    console.print(f"  - {k}.jsonl: {v:,} records")
        else:
            json_file = target / "export.json"
            json_file.write_text(run.model_dump_json(indent=2), encoding="utf-8")
            if json_out:
                formatter.output({"status": "success", "format": "json", "path": str(json_file)})
            else:
                console.print(f"[bold green]Exported monolithic JSON to: {json_file}[/bold green]")

    except Exception as e:
        formatter.print_error(f"Export failed: {e}")
        raise typer.Exit(1)
