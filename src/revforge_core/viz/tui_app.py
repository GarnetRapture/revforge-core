from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, Tree, Static
from textual.containers import Horizontal
from textual.binding import Binding

from revforge_core.core.analyzer import BinaryAnalyzer


class DisassemblyView(Static):
    """
    Widget to display the raw disassembly text.
    """
    pass


class RevForgeTUI(App):
    """
    Interactive Terminal User Interface for RevForge leveraging Textual.
    """

    CSS = """
    #main-container {
        layout: horizontal;
    }

    #func-tree {
        width: 30%;
        height: 100%;
        border-right: solid green;
    }

    #disasm-view {
        width: 70%;
        height: 100%;
        padding: 1 2;
        background: $boost;
        overflow-y: scroll;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
    ]

    def __init__(self, filepath: str):
        """
        Initializes the TUI with the target binary file path.
        """
        super().__init__()
        self.filepath = filepath
        self.analyzer = BinaryAnalyzer(filepath)

    def compose(self) -> ComposeResult:
        """
        Constructs the UI layout.
        """
        yield Header()
        with Horizontal(id="main-container"):
            yield Tree("Functions", id="func-tree")
            yield DisassemblyView("Select a function to view disassembly...", id="disasm-view")
        yield Footer()

    def on_mount(self) -> None:
        """
        Triggered when the app is mounted. Starts the analysis process and populates the tree.
        """
        disasm_view = self.query_one("#disasm-view", DisassemblyView)
        disasm_view.update("Analyzing binary, please wait...\nThis might take a few moments depending on the file size.")
        
        self.run_worker(self.perform_analysis, exclusive=True)

    async def perform_analysis(self) -> None:
        """
        Asynchronously runs the binary analysis and updates the UI upon completion.
        """
        self.analyzer.analyze()
        funcs = self.analyzer.get_functions()
        
        tree = self.query_one("#func-tree", Tree)
        tree.root.expand()

        for addr, func in funcs.items():
            if not func.is_simprocedure and not func.is_plt:
                label = f"{func.name} @ {hex(addr)}"
                tree.root.add_leaf(label, data=addr)
                
        disasm_view = self.query_one("#disasm-view", DisassemblyView)
        info = self.analyzer.get_binary_info()
        info_str = "\n".join([f"{k}: {v}" for k, v in info.items()])
        disasm_view.update(f"Analysis Complete.\n{info_str}\n\nSelect a function from the left panel.")

    def on_tree_node_selected(self, event: Tree.NodeSelected) -> None:
        """
        Handles the event when a function node is selected in the tree.
        """
        if event.node.data is None:
            return

        func_addr = event.node.data
        disasm_text = self.analyzer.get_function_disassembly(func_addr)
        
        disasm_view = self.query_one("#disasm-view", DisassemblyView)
        if not disasm_text.strip():
            disasm_view.update(f"No valid disassembly found for {hex(func_addr)}.")
        else:
            disasm_view.update(disasm_text)
