from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, TabbedContent, TabPane, DataTable
from textual.binding import Binding

from revforge_core.core.mapper import MemoryMapper
from revforge_core.core.analyzer import FastAnalyzer
from revforge_core.core.extractor import StringExtractor
from revforge_core.viz.hex_view import HexView
from revforge_core.viz.disasm_view import DisasmView


class RevForgeTUI(App):
    """
    Enterprise level TUI for IDA-like binary analysis.
    """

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

    def __init__(self, filepath: str):
        super().__init__()
        self.filepath = filepath
        
        self.mapper = MemoryMapper(filepath)
        self.analyzer = FastAnalyzer(self.mapper)
        self.extractor = StringExtractor(self.mapper)

    def compose(self) -> ComposeResult:
        """
        Builds the 4-tab layout.
        """
        yield Header()
        
        with TabbedContent():
            with TabPane("Disassembly", id="tab-disasm"):
                yield DisasmView(self.analyzer, id="view-disasm")
                
            with TabPane("Hex View", id="tab-hex"):
                yield HexView(self.mapper, id="view-hex")
                
            with TabPane("Strings", id="tab-strings"):
                yield DataTable(id="view-strings")
                
            with TabPane("Info", id="tab-info"):
                yield DataTable(id="view-info")
                
        yield Footer()

    def on_mount(self) -> None:
        """
        Triggers background analysis.
        """
        self.run_worker(self.perform_analysis, exclusive=True)

    async def perform_analysis(self) -> None:
        """
        Executes Capstone linear sweep and String extraction, then updates UI.
        """
        self.analyzer.analyze()
        self.analyzer.build_xrefs()
        self.extractor.extract()
        
        self.call_from_thread(self._update_ui)

    def _update_ui(self) -> None:
        """
        Populates all tabs with the processed data.
        """
        disasm_view = self.query_one("#view-disasm", DisasmView)
        disasm_view.populate()
        
        hex_view = self.query_one("#view-hex", HexView)
        sections = self.mapper.get_sections()
        if ".text" in sections:
            hex_view.load_section(".text")
        elif sections:
            hex_view.load_section(list(sections.keys())[0])
            
        strings_view = self.query_one("#view-strings", DataTable)
        strings_view.add_columns("Address", "String")
        for addr, s in self.extractor.strings.items():
            strings_view.add_row(f"{addr:08X}", s)
            
        info_view = self.query_one("#view-info", DataTable)
        info_view.add_columns("Property", "Value")
        info = self.mapper.get_binary_info()
        for k, v in info.items():
            info_view.add_row(k, v)
