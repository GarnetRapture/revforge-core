"""CLI decompile command for native C pseudocode decompilation."""

from __future__ import annotations

from typing import Optional
from rich.syntax import Syntax
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.core.workspace import Workspace
from revforge_core.decompiler.engine import DecompilerEngine


def decompile_command(
    workspace_path: str = typer.Argument(..., help="Path to workspace directory"),
    address: Optional[str] = typer.Option(None, "--address", "-a", help="Hex or decimal address of function to decompile"),
    name: Optional[str] = typer.Option(None, "--name", "-n", help="Function name to decompile"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """Decompile functions in workspace into readable, structured C pseudocode."""
    formatter = OutputFormatter(json_out)
    try:
        ws = Workspace.open(workspace_path)
        if not ws.run or not ws.run.functions:
            formatter.print_error("Workspace contains no recovered functions to decompile.")
            raise typer.Exit(1)

        target_func = None

        if address:
            target_va = int(address, 16) if address.startswith("0x") or address.startswith("0X") else int(address)
            for f in ws.run.functions.values():
                if f.entry_va == target_va or (f.entry_va <= target_va < (f.entry_va + f.size_bytes)):
                    target_func = f
                    break
        elif name:
            for f in ws.run.functions.values():
                if f.name == name:
                    target_func = f
                    break
        else:
            # Default to first function
            target_func = next(iter(ws.run.functions.values()))

        if not target_func:
            formatter.print_error(f"Function not found matching target criteria.")
            raise typer.Exit(1)

        engine = DecompilerEngine()
        c_code = engine.decompile(target_func, ws.run.basic_blocks, ws.run.instructions)

        if json_out:
            formatter.output({
                "function_id": target_func.id,
                "name": target_func.name,
                "entry_va": hex(target_func.entry_va),
                "size_bytes": target_func.size_bytes,
                "c_pseudocode": c_code,
            })
        else:
            syntax = Syntax(c_code, "c", theme="monokai", line_numbers=True)
            console.print(syntax)

    except Exception as e:
        formatter.print_error(f"Decompilation failed: {e}")
        raise typer.Exit(1)
