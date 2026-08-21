"""Textual widget for displaying decompiled C pseudocode in TUI."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from revforge_core.core.workspace import Workspace
from revforge_core.decompiler.engine import DecompilerEngine


class DecompileView(VerticalScroll):
    """Interactive C pseudocode viewer widget for TUI."""

    def __init__(self, workspace: Workspace, **kwargs):
        super().__init__(**kwargs)
        self.workspace = workspace
        self.engine = DecompilerEngine(optimize_ssa=True)
        self.code_widget = Static("// Select a function to view decompiled C pseudocode.", id="c-code-text")

    def compose(self) -> ComposeResult:
        yield self.code_widget

    def decompile_function_by_va(self, ea: int) -> None:
        """Decompile the function at the given address and update view."""
        run = self.workspace.run
        if not run:
            return

        target_func = None
        for f in run.functions.values():
            if f.entry_va == ea or (f.entry_va <= ea < (f.entry_va + f.size_bytes)):
                target_func = f
                break

        if not target_func:
            self.code_widget.update(f"// Function at address 0x{ea:X} not found.")
            return

        c_code = self.engine.decompile(target_func, run.basic_blocks, run.instructions)
        self.code_widget.update(c_code)

    def decompile_first_function(self) -> None:
        """Decompile the first recovered function."""
        run = self.workspace.run
        if run and run.functions:
            first_func = next(iter(run.functions.values()))
            self.decompile_function_by_va(first_func.entry_va)
