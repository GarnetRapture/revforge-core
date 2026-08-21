"""Terminal User Interface (TUI) application for exploring RevForge workspaces."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Footer, Header, TabbedContent, TabPane

from revforge_core.core.workspace import Workspace
from revforge_core.crypto.detector import CryptoDetector
from revforge_core.viz.decompile_view import DecompileView
from revforge_core.viz.disasm_view import DisasmView
from revforge_core.viz.hex_view import HexView


class RevForgeTUIApp(App):
    """Modern Textual TUI for navigating binary analysis workspaces."""

    CSS = """
    Screen {
        background: #0d1117;
        color: #c9d1d9;
    }

    Header {
        background: #161b22;
        color: #58a6ff;
        text-style: bold;
    }

    Footer {
        background: #161b22;
        color: #8b949e;
    }

    TabbedContent {
        height: 100%;
        width: 100%;
        background: #0d1117;
    }

    TabPane {
        padding: 0;
    }

    DisasmView {
        height: 100%;
        overflow-y: scroll;
        background: #090d13;
        padding: 1 2;
        color: #7ee787;
    }

    DecompileView {
        height: 100%;
        overflow-y: scroll;
        background: #090d13;
        padding: 1 2;
        color: #79c0ff;
    }

    HexView {
        height: 100%;
        overflow-y: scroll;
        background: #090d13;
        padding: 1 2;
        color: #e6edf3;
    }

    DataTable {
        height: 100%;
        background: #0d1117;
    }

    DataTable > .datatable--header {
        background: #21262d;
        color: #58a6ff;
        text-style: bold;
    }

    DataTable > .datatable--cursor {
        background: #1f6feb;
        color: #ffffff;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
        Binding("d", "switch_disasm", "Disasm", show=True),
        Binding("c", "switch_decompile", "Decompile", show=True),
        Binding("f", "switch_funcs", "Functions", show=True),
        Binding("s", "switch_strings", "Strings", show=True),
        Binding("x", "switch_xrefs", "XREFs", show=True),
    ]

    def __init__(self, workspace: Workspace):
        super().__init__()
        self.workspace = workspace

    def compose(self) -> ComposeResult:
        yield Header()

        with TabbedContent(id="main-tabs"):
            with TabPane("Disassembly [d]", id="tab-disasm"):
                yield DisasmView(self.workspace, id="view-disasm")

            with TabPane("Decompiler (C) [c]", id="tab-decompile"):
                yield DecompileView(self.workspace, id="view-decompile")

            with TabPane("Hex View", id="tab-hex"):
                yield HexView(self.workspace, id="view-hex")

            with TabPane("Functions [f]", id="tab-funcs"):
                yield DataTable(id="view-funcs")

            with TabPane("Strings [s]", id="tab-strings"):
                yield DataTable(id="view-strings")

            with TabPane("XREFs [x]", id="tab-xrefs"):
                yield DataTable(id="view-xrefs")

            with TabPane("Crypto & Info", id="tab-info"):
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

        # 2. Decompile First Function
        decompile_view = self.query_one("#view-decompile", DecompileView)
        decompile_view.decompile_first_function()

        # 3. Hex View
        hex_view = self.query_one("#view-hex", HexView)
        if run.sections:
            hex_view.load_section(run.sections[0].name)

        # 4. Functions Table
        funcs_table = self.query_one("#view-funcs", DataTable)
        funcs_table.cursor_type = "row"
        funcs_table.add_columns("Name", "Entry VA", "RVA", "Size", "Blocks", "Confidence")
        for f in sorted(run.functions.values(), key=lambda x: x.entry_va)[:500]:
            funcs_table.add_row(
                f.name,
                hex(f.entry_va),
                hex(f.entry_rva),
                str(f.size_bytes),
                str(len(f.basic_block_ids)),
                f.confidence.value,
                key=str(f.entry_va),
            )

        # 5. Strings Table
        strings_table = self.query_one("#view-strings", DataTable)
        strings_table.cursor_type = "row"
        strings_table.add_columns("Address", "Encoding", "Length", "Text")
        for s in list(run.strings.values())[:500]:
            strings_table.add_row(hex(s.va), s.encoding, str(s.length), s.text)

        # 6. XREFs Table
        xrefs_table = self.query_one("#view-xrefs", DataTable)
        xrefs_table.cursor_type = "row"
        xrefs_table.add_columns("Type", "From VA", "To VA", "From Entity", "To Entity")
        for r in list(run.references.values())[:500]:
            xrefs_table.add_row(r.ref_type.value.upper(), hex(r.from_va), hex(r.to_va), r.from_id, r.to_id)

        # 7. Crypto & Binary Info
        info_table = self.query_one("#view-info", DataTable)
        info_table.cursor_type = "row"
        info_table.add_columns("Category", "Property", "Value")
        info_table.add_row("Artifact", "Path", str(run.artifact.path))
        info_table.add_row("Artifact", "SHA-256", run.artifact.sha256)
        info_table.add_row("Artifact", "Size", f"{run.artifact.size:,} bytes")
        info_table.add_row("Format", "Type", run.format.value.upper())
        info_table.add_row(
            "Architecture",
            "Target",
            f"{run.architecture.family.value} ({run.architecture.bits}-bit, {run.architecture.endianness.value})",
        )
        info_table.add_row("Memory", "Entry Point", hex(run.entry_point))
        info_table.add_row("Memory", "Image Base", hex(run.image_base))

        # Scan for crypto constants in workspace raw bytes if file exists
        if run.artifact.path.exists():
            data = run.artifact.path.read_bytes()
            detector = CryptoDetector(data)
            findings = detector.scan_all()
            for finding in findings:
                info_table.add_row("Crypto", finding.name, f"0x{finding.offset:X} ({finding.confidence*100:.0f}%)")

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Handle row selection on Functions table to jump to and decompile selected function."""
        if event.data_table.id == "view-funcs" and event.row_key.value:
            try:
                ea = int(event.row_key.value)
                decompile_view = self.query_one("#view-decompile", DecompileView)
                decompile_view.decompile_function_by_va(ea)

                # Switch active tab to decompile tab
                tabs = self.query_one("#main-tabs", TabbedContent)
                tabs.active = "tab-decompile"
            except Exception:
                pass

    def action_switch_disasm(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-disasm"

    def action_switch_decompile(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-decompile"

    def action_switch_funcs(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-funcs"

    def action_switch_strings(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-strings"

    def action_switch_xrefs(self) -> None:
        self.query_one("#main-tabs", TabbedContent).active = "tab-xrefs"
