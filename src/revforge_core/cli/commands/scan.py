"""CLI scan command for discovering and probing binaries in directories."""

from __future__ import annotations

from pathlib import Path
from typing import List

import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.orchestrator import AnalysisOrchestrator


def scan_command(
    target: str = typer.Argument(..., help="Directory or file path to scan"),
    json_out: bool = typer.Option(False, "--json", help="Output results in JSON format"),
) -> None:
    """Recursively scan a target directory or file and identify all executable artifacts."""
    target_path = Path(target)
    formatter = OutputFormatter(json_out)

    if not target_path.exists():
        formatter.print_error(f"Target path does not exist: {target_path}")
        raise typer.Exit(1)

    files_to_scan: List[Path] = []
    if target_path.is_file():
        files_to_scan.append(target_path)
    else:
        for p in target_path.rglob("*"):
            if p.is_file() and not p.name.startswith("."):
                files_to_scan.append(p)

    results = []
    table = OutputFormatter.create_table("Discovered Artifacts", ["Path", "Size", "Format", "Architecture", "Entry Point"])

    for file_path in files_to_scan:
        try:
            orch = AnalysisOrchestrator(file_path)
            report = orch.identify()
            arch_str = f"{report.architecture.family.value} ({report.architecture.bits}-bit)"
            results.append({
                "path": str(file_path),
                "size": report.artifact.size,
                "format": report.format.value,
                "architecture": arch_str,
                "entry_point": hex(report.entry_point),
            })
            table.add_row(str(file_path), f"{report.artifact.size:,}", report.format.value.upper(), arch_str, hex(report.entry_point))
        except Exception:
            # Skip non-executable/unsupported files gracefully during scan
            pass

    if json_out:
        formatter.output({"scanned_count": len(files_to_scan), "matched_artifacts": results})
    else:
        if results:
            formatter.output(table)
            console.print(f"[bold green]Found {len(results)} executable artifacts among {len(files_to_scan)} files.[/bold green]")
        else:
            console.print(f"[yellow]No supported binary executables found in {target_path}[/yellow]")
