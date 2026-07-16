import angr
from typing import Dict, List, Any


class BinaryAnalyzer:
    """
    Core binary analysis engine leveraging angr for Control Flow Graph (CFG) extraction.
    """

    def __init__(self, filepath: str):
        """
        Initializes the binary analyzer with the given file path.
        """
        self.filepath = filepath
        self.project = angr.Project(filepath, auto_load_libs=False)
        self.cfg = None

    def analyze(self) -> None:
        """
        Generates the Control Flow Graph (CFGFast) for the loaded binary.
        """
        self.cfg = self.project.analyses.CFGFast()

    def get_functions(self) -> Dict[int, Any]:
        """
        Retrieves a dictionary of identified functions from the generated CFG.
        """
        if self.cfg is None:
            return {}
        return self.project.kb.functions

    def get_function_disassembly(self, func_addr: int) -> str:
        """
        Returns the raw disassembly block string for a specific function address.
        """
        if self.cfg is None:
            return ""
        
        try:
            func = self.project.kb.functions[func_addr]
            blocks = []
            for block in sorted(func.blocks, key=lambda b: b.addr):
                try:
                    capstone_block = block.capstone
                    blocks.append(str(capstone_block))
                except Exception:
                    continue
            return "\n".join(blocks)
        except KeyError:
            return ""

    def get_binary_info(self) -> Dict[str, str]:
        """
        Retrieves basic architectural metadata of the loaded binary.
        """
        return {
            "Architecture": self.project.arch.name,
            "Bitness": str(self.project.arch.bits),
            "Entry Point": hex(self.project.entry)
        }
