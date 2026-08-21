"""Hex viewer component for Textual TUI."""

from __future__ import annotations

from pathlib import Path
from textual.widgets import Static

from revforge_core.core.workspace import Workspace


class HexView(Static):
    """Formats raw binary data into classic IDA/hex-editor styled view."""

    def __init__(self, workspace: Workspace, **kwargs):
        super().__init__(**kwargs)
        self.workspace = workspace
        self.raw_data: bytes = b""
        self._load_data()

    def _load_data(self) -> None:
        run = self.workspace.run
        if run and Path(run.artifact.path).exists():
            try:
                self.raw_data = Path(run.artifact.path).read_bytes()
            except Exception:
                self.raw_data = b""

    def load_section(self, section_name: str) -> None:
        """Render hex dump for a given section."""
        run = self.workspace.run
        if not run:
            self.update("No active analysis run.")
            return

        target_sec = None
        for sec in run.sections:
            if sec.name == section_name:
                target_sec = sec
                break

        if not target_sec or target_sec.file_offset is None:
            self.update(f"Section {section_name} has no mapped file offset.")
            return

        offset = target_sec.file_offset
        size = min(target_sec.raw_size, 4096)
        slice_bytes = self.raw_data[offset : offset + size]

        lines = []
        for i in range(0, len(slice_bytes), 16):
            chunk = slice_bytes[i : i + 16]
            addr_str = f"{target_sec.va + i:08X}"
            hex_parts = [f"{b:02X}" for b in chunk]
            hex_str = " ".join(hex_parts).ljust(48)
            ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"{addr_str}  {hex_str}  |{ascii_str}|")

        header = f"--- Section: {section_name} (VA: 0x{target_sec.va:X}, {size:,} bytes) ---\n\n"
        self.update(header + "\n".join(lines))

