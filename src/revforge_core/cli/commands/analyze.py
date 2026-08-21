"""CLI analyze command for executing complete binary analysis pipelines."""

from __future__ import annotations

from typing import Optional
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.config import AnalysisConfig
from revforge_core.core.errors import RevForgeError
from revforge_core.core.orchestrator import AnalysisOrchestrator
from revforge_core.reporting.markdown import generate_markdown_report
from revforge_core.reporting.summary import generate_summary


def analyze_command(
    filepath: str = typer.Argument(..., help="Path to the binary file to analyze"),
    out: Optional[str] = typer.Option(None, "--out", "-o", help="Output directory for the analysis workspace"),
    json_out: bool = typer.Option(False, "--json", help="Output execution summary as JSON"),
    strict: bool = typer.Option(False, "--strict", help="Fail on partial analysis warnings"),
    min_string: int = typer.Option(4, "--min-string-len", help="Minimum string extraction length"),
) -> None:
    """Run full reverse engineering pipeline on binary and generate persisted workspace."""
    formatter = OutputFormatter(json_out)
    config = AnalysisConfig(min_string_length=min_string, strict=strict)

    try:
        orchestrator = AnalysisOrchestrator(filepath, config=config)
        if not json_out:
            console.print(f"[bold cyan]Starting full analysis of: {filepath}[/bold cyan]")

        workspace = orchestrator.analyze(out_dir=out)
        run = workspace.run
        assert run is not None

        # Write markdown report to workspace reports directory
        report_md = generate_markdown_report(run)
        report_path = workspace.reports_dir / "analysis_report.md"
        report_path.write_text(report_md, encoding="utf-8")

        summary = generate_summary(run)
        summary["workspace_path"] = str(workspace.path)
        summary["report_path"] = str(report_path)

        if json_out:
            formatter.output(summary)
        else:
            stats = summary["statistics"]
            table = OutputFormatter.create_table("Analysis Artifact Statistics", ["Category", "Count"])
            table.add_row("Sections Total", str(stats["sections_total"]))
            table.add_row("Executable Sections", str(stats["executable_sections"]))
            table.add_row("Symbols", f"{stats['symbols']:,}")
            table.add_row("Imports", f"{stats['imports']:,}")
            table.add_row("Exports", f"{stats['exports']:,}")
            table.add_row("Functions Recovered", f"{stats['functions']:,}")
            table.add_row("Basic Blocks", f"{stats['basic_blocks']:,}")
            table.add_row("Instructions Disassembled", f"{stats['instructions']:,}")
            table.add_row("Extracted Strings", f"{stats['strings']:,}")
            table.add_row("Typed Cross-References", f"{stats['references']:,}")

            console.print(table)
            console.print("[bold green]Analysis complete![/bold green]")
            console.print(f"  [bold]Workspace Directory:[/bold] {workspace.path}")
            console.print(f"  [bold]SQLite Database:[/bold]     {workspace.sqlite_path}")
            console.print(f"  [bold]Markdown Report:[/bold]     {report_path}")

    except RevForgeError as e:
        formatter.print_error(str(e))
        raise typer.Exit(1)
    except Exception as e:
        formatter.print_error(f"Analysis failed: {e}")
        raise typer.Exit(1)
