"""Terminal User Interface (TUI) application for exploring RevForge workspaces."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Footer, Header, TabbedContent, TabPane

from revforge_core.core.workspace import Workspace
from revforge_core.viz.disasm_view import DisasmView
from revforge_core.viz.hex_view import HexView


class RevForgeTUIApp(App):
    """Textual TUI for navigating binary analysis workspaces."""

    CSS = """
    TabbedContent {
        height: 100%;
        width: 100%;
    }
    
    HexView {
        height: 100%;
        overflow-y: scroll;
        background: $boost;
        padding: 1 2;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(self, workspace: Workspace):
        super().__init__()
        self.workspace = workspace

    def compose(self) -> ComposeResult:
        yield Header()

        with TabbedContent():
            with TabPane("Disassembly", id="tab-disasm"):
                yield DisasmView(self.workspace, id="view-disasm")

            with TabPane("Hex View", id="tab-hex"):
                yield HexView(self.workspace, id="view-hex")

            with TabPane("Functions", id="tab-funcs"):
                yield DataTable(id="view-funcs")

            with TabPane("Strings", id="tab-strings"):
                yield DataTable(id="view-strings")

            with TabPane("XREFs", id="tab-xrefs"):
                yield DataTable(id="view-xrefs")

            with TabPane("Info", id="tab-info"):
                yield DataTable(id="view-info")

        yield Footer()

    def on_mount(self) -> None:
        """Populate all tabs with workspace data upon mount."""
        run = self.workspace.run
        if not run:
            return

        # 1. Disassembly
        disasm_view = self.query_one("#view-disasm", DisasmView)
        disasm_view.populate()

        # 2. Hex View
        hex_view = self.query_one("#view-hex", HexView)
        if run.sections:
            hex_view.load_section(run.sections[0].name)

        # 3. Functions
        funcs_table = self.query_one("#view-funcs", DataTable)
        funcs_table.add_columns("Name", "Entry VA", "RVA", "Size", "Blocks", "Confidence")
        for f in sorted(run.functions.values(), key=lambda x: x.entry_va)[:500]:
            funcs_table.add_row(
                f.name,
                hex(f.entry_va),
                hex(f.entry_rva),
                str(f.size_bytes),
                str(len(f.basic_block_ids)),
                f.confidence.value,
            )

        # 4. Strings
        strings_table = self.query_one("#view-strings", DataTable)
        strings_table.add_columns("Address", "Encoding", "Length", "Text")
        for s in list(run.strings.values())[:500]:
            strings_table.add_row(hex(s.va), s.encoding, str(s.length), s.text)

        # 5. XREFs
        xrefs_table = self.query_one("#view-xrefs", DataTable)
        xrefs_table.add_columns("Type", "From VA", "To VA", "From Entity", "To Entity")
        for r in list(run.references.values())[:500]:
            xrefs_table.add_row(r.ref_type.value.upper(), hex(r.from_va), hex(r.to_va), r.from_id, r.to_id)

        # 6. Binary Info
        info_table = self.query_one("#view-info", DataTable)
        info_table.add_columns("Property", "Value")
        info_table.add_row("Artifact Path", str(run.artifact.path))
        info_table.add_row("SHA-256", run.artifact.sha256)
        info_table.add_row("File Size", f"{run.artifact.size:,} bytes")
        info_table.add_row("Format", run.format.value.upper())
        info_table.add_row(
            "Architecture",
            f"{run.architecture.family.value} ({run.architecture.bits}-bit, {run.architecture.endianness.value})",
        )
        info_table.add_row("Entry Point", hex(run.entry_point))
        info_table.add_row("Image Base", hex(run.image_base))

