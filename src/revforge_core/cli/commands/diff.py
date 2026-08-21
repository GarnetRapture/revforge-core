"""CLI diff command for comparing two binaries or workspaces."""

from __future__ import annotations

from pathlib import Path
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.orchestrator import AnalysisOrchestrator
from revforge_core.core.workspace import Workspace
from revforge_core.diff.ir_diff import IRDiffEngine


def diff_command(
    old_target: str = typer.Argument(..., help="Path to original binary or workspace"),
    new_target: str = typer.Argument(..., help="Path to new binary or workspace"),
    json_out: bool = typer.Option(False, "--json", help="Output diff result as JSON"),
) -> None:
    """Compare two binaries or analysis workspaces and report structural changes."""
    formatter = OutputFormatter(json_out)
    try:
        old_path = Path(old_target)
        new_path = Path(new_target)

        # Load or analyze old target
        if old_path.is_dir() and (old_path / "manifest.json").exists():
            old_run = Workspace.open(old_path).run
        else:
            old_run = AnalysisOrchestrator(old_path).analyze().run

        # Load or analyze new target
        if new_path.is_dir() and (new_path / "manifest.json").exists():
            new_run = Workspace.open(new_path).run
        else:
            new_run = AnalysisOrchestrator(new_path).analyze().run

        assert old_run is not None and new_run is not None
        diff_res = IRDiffEngine.diff(old_run, new_run)

        if json_out:
            formatter.output({
                "added_functions": [f.__dict__ for f in diff_res.added_functions],
                "removed_functions": [f.__dict__ for f in diff_res.removed_functions],
                "modified_functions": [f.__dict__ for f in diff_res.modified_functions],
                "added_strings": diff_res.added_strings,
                "removed_strings": diff_res.removed_strings,
                "added_imports": diff_res.added_imports,
                "removed_imports": diff_res.removed_imports,
            })
        else:
            console.print(f"[bold cyan]=== Binary Diff: {old_target} vs {new_target} ===[/bold cyan]\n")

            # Functions table
            table = OutputFormatter.create_table("Function Changes", ["Status", "Function Name", "Old Size", "New Size", "Delta"])
            for f in diff_res.added_functions:
                table.add_row("[green]ADDED[/green]", f.name, "-", str(f.new_size), f"+{f.new_size}")
            for f in diff_res.removed_functions:
                table.add_row("[red]REMOVED[/red]", f.name, str(f.old_size), "-", f"-{f.old_size}")
            for f in diff_res.modified_functions:
                delta_str = f"+{f.size_delta}" if f.size_delta > 0 else str(f.size_delta)
                table.add_row("[yellow]MODIFIED[/yellow]", f.name, str(f.old_size), str(f.new_size), delta_str)

            formatter.output(table)
            console.print(f"  [bold]Added Strings:[/bold]   {len(diff_res.added_strings)}")
            console.print(f"  [bold]Removed Strings:[/bold] {len(diff_res.removed_strings)}")
            console.print(f"  [bold]Added Imports:[/bold]   {len(diff_res.added_imports)}")
            console.print(f"  [bold]Removed Imports:[/bold] {len(diff_res.removed_imports)}")

    except Exception as e:
        formatter.print_error(f"Diff command failed: {e}")
        raise typer.Exit(1)
