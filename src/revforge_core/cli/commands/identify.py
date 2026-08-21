"""CLI identify command for container format and architecture resolution."""

from __future__ import annotations

import typer
from rich.table import Table

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.errors import RevForgeError
from revforge_core.core.orchestrator import AnalysisOrchestrator


def identify_command(
    filepath: str = typer.Argument(..., help="Path to the binary file to identify"),
    json_out: bool = typer.Option(False, "--json", help="Output result as structured JSON"),
) -> None:
    """Identify binary container format, architecture backend, and justification evidence."""
    formatter = OutputFormatter(json_out)
    try:
        orchestrator = AnalysisOrchestrator(filepath)
        report = orchestrator.identify()

        if json_out:
            formatter.output(report)
        else:
            arch = report.architecture
            console.print(f"[bold cyan]=== Binary Identification: {filepath} ===[/bold cyan]")
            console.print(f"  [bold green]Artifact ID:[/bold green]    {report.artifact.id}")
            console.print(f"  [bold green]SHA-256:[/bold green]        {report.artifact.sha256}")
            console.print(f"  [bold green]File Size:[/bold green]      {report.artifact.size:,} bytes")
            console.print(f"  [bold green]Container:[/bold green]      {report.format.value.upper()}")
            console.print(f"  [bold green]Architecture:[/bold green]   {arch.family.value} ({arch.bits}-bit, {arch.endianness.value}-endian)")
            console.print(f"  [bold green]Instruction:[/bold green]    {arch.instruction_set.value}")
            console.print(f"  [bold green]Machine:[/bold green]        {arch.machine}")
            console.print(f"  [bold green]Entry Point:[/bold green]    {hex(report.entry_point)}")
            console.print(f"  [bold green]Image Base:[/bold green]     {hex(report.image_base)}")
            console.print(f"  [bold green]Parser:[/bold green]         {report.parser} (v{report.parser_version})")

            if report.evidence:
                console.print("\n[bold yellow]Evidence & Observations:[/bold yellow]")
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("Kind")
                table.add_column("Offset")
                table.add_column("Raw Bytes")
                table.add_column("Description")

                for ev in report.evidence:
                    offset_str = f"0x{ev.file_offset:X}" if ev.file_offset is not None else "-"
                    bytes_str = ev.raw_bytes if ev.raw_bytes else "-"
                    table.add_row(ev.kind.value, offset_str, bytes_str, ev.description)
                console.print(table)

    except RevForgeError as e:
        formatter.print_error(str(e))
        raise typer.Exit(1)
    except Exception as e:
        formatter.print_error(f"Unexpected error during identification: {e}")
        raise typer.Exit(1)
