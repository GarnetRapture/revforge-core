from textual.widgets import DataTable
from revforge_core.core.analyzer import FastAnalyzer


class DisasmView(DataTable):
    """
    Interactive table view for disassembled instructions and XREFs.
    """
    
    def __init__(self, analyzer: FastAnalyzer, **kwargs):
        super().__init__(**kwargs)
        self.analyzer = analyzer
        self.cursor_type = "row"
        self.add_columns("Address", "Hex", "Mnemonic", "Operands", "XREFs To")
        
    def populate(self) -> None:
        """
        Fills the table with instructions from the analyzer.
        """
        self.clear()
        
        sorted_addrs = sorted(self.analyzer.instructions.keys())
        for addr in sorted_addrs:
            node = self.analyzer.instructions[addr]
            
            addr_str = f"{addr:08X}"
            xref_str = ", ".join([f"{x:08X}" for x in node.xrefs_to]) if node.xrefs_to else ""
            
            self.add_row(
                addr_str,
                node.bytes_hex,
                node.mnemonic,
                node.op_str,
                xref_str,
                key=str(addr)
            )
