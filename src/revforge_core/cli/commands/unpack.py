"""CLI unpack command for dynamic emulation unpacking and OEP dumping."""

from __future__ import annotations

from pathlib import Path
from typing import Optional
import typer

from revforge_core.binary.loader import BinaryLoader
from revforge_core.cli.output import OutputFormatter, console
from revforge_core.emulation.unpacker import DynamicUnpacker


def unpack_command(
    target_path: str = typer.Argument(..., help="Path to packed binary to emulate and unpack"),
    out_dump: Optional[str] = typer.Option(None, "--out", "-o", help="Destination file path to save unpacked memory dump"),
    max_steps: int = typer.Option(50000, "--max-steps", help="Maximum emulation instruction count"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """Emulate packing stub, detect self-modifying W^X violations, and dump decrypted OEP payload."""
    formatter = OutputFormatter(json_out)
    try:
        path = Path(target_path)
        loader = BinaryLoader(path)
        raw_bytes = path.read_bytes()

        unpacker = DynamicUnpacker(bits=64 if loader.report and loader.report.architecture.bits == 64 else 32)
        res = unpacker.unpack_buffer(
            raw_image=raw_bytes,
            base_va=loader.image_base,
            entry_point_va=loader.entry_point,
            max_steps=max_steps,
        )

        if out_dump:
            dest = Path(out_dump)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(res.unpacked_memory_dump)

        if json_out:
            formatter.output({
                "target": str(path),
                "initial_entry_point": hex(res.initial_ep_va),
                "original_entry_point_oep": hex(res.oep_va),
                "instructions_emulated": res.instructions_executed,
                "modified_bytes_count": res.modified_byte_count,
                "dump_saved_to": out_dump if out_dump else None,
            })
        else:
            console.print(f"[bold cyan]=== Dynamic Unpacking Results: {path.name} ===[/bold cyan]")
            table = OutputFormatter.create_table("Unpacking Metrics", ["Property", "Value"])
            table.add_row("Initial Entry Point", f"0x{res.initial_ep_va:X}")
            table.add_row("Discovered OEP", f"0x{res.oep_va:X}")
            table.add_row("Emulated Steps", f"{res.instructions_executed:,}")
            table.add_row("Self-Modified Bytes", f"{res.modified_byte_count:,} bytes")
            if out_dump:
                table.add_row("Saved Memory Dump", out_dump)
            formatter.output(table)

    except Exception as e:
        formatter.print_error(f"Unpacking failed: {e}")
        raise typer.Exit(1)
