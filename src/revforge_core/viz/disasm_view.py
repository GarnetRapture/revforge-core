"""Disassembly table component for Textual TUI."""

from __future__ import annotations

from textual.widgets import DataTable

from revforge_core.core.workspace import Workspace


class DisasmView(DataTable):
    """Interactive table view for disassembled instructions and XREFs."""

    def __init__(self, workspace: Workspace, **kwargs):
        super().__init__(**kwargs)
        self.workspace = workspace
        self.cursor_type = "row"
        self.add_columns("Address", "RVA", "Bytes", "Mnemonic", "Operands", "Branch Target")

    def populate(self) -> None:
        """Fills the table with instructions from the workspace."""
        self.clear()
        run = self.workspace.run
        if not run:
            return

        sorted_insns = sorted(run.instructions.values(), key=lambda i: i.va)
        for insn in sorted_insns[:1000]:  # Cap for UI responsiveness
            addr_str = f"0x{insn.va:X}"
            rva_str = f"0x{insn.rva:X}"
            target_str = hex(insn.target_va) if insn.target_va is not None else ""

            self.add_row(
                addr_str,
                rva_str,
                insn.bytes_hex,
                insn.mnemonic,
                insn.op_str,
                target_str,
                key=str(insn.va),
            )

