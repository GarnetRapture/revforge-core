import capstone
from typing import Dict, List, Set
from revforge_core.core.mapper import MemoryMapper


class DisasmNode:
    """
    Represents a single disassembled instruction.
    """
    def __init__(self, address: int, mnemonic: str, op_str: str, bytes_hex: str):
        self.address = address
        self.mnemonic = mnemonic
        self.op_str = op_str
        self.bytes_hex = bytes_hex
        self.xrefs_to: Set[int] = set()
        self.xrefs_from: Set[int] = set()


class FastAnalyzer:
    """
    High-performance disassembler and XREF generator using Capstone.
    """

    def __init__(self, mapper: MemoryMapper):
        self.mapper = mapper
        self.instructions: Dict[int, DisasmNode] = {}
        self.functions: Set[int] = set()
        
        info = self.mapper.get_binary_info()
        arch = capstone.CS_ARCH_X86
        mode = capstone.CS_MODE_64 if "AMD64" in info.get("Architecture", "") else capstone.CS_MODE_32
        
        self.md = capstone.Cs(arch, mode)
        self.md.detail = True

    def analyze(self) -> None:
        """
        Disassembles executable sections and builds the XREF graph.
        """
        sections = self.mapper.get_sections()
        exec_sections = {name: data for name, data in sections.items() if name in [".text", ".code"]}
        
        if not exec_sections:
            if ".text" not in sections:
                return

        for sec_name, (vaddr, size) in exec_sections.items():
            code_bytes = self.mapper.read_memory(vaddr, size)
            if not code_bytes:
                continue
                
            self._disassemble_block(code_bytes, vaddr)

    def _disassemble_block(self, code: bytes, base_addr: int) -> None:
        """
        Performs linear sweep disassembly.
        """
        for i in self.md.disasm(code, base_addr):
            node = DisasmNode(i.address, i.mnemonic, i.op_str, i.bytes.hex())
            self.instructions[i.address] = node
            
            if capstone.CS_GRP_JUMP in i.groups or capstone.CS_GRP_CALL in i.groups:
                if i.operands:
                    op = i.operands[0]
                    if op.type == capstone.x86.X86_OP_IMM:
                        target = op.imm
                        node.xrefs_to.add(target)
                        if capstone.CS_GRP_CALL in i.groups:
                            self.functions.add(target)

    def build_xrefs(self) -> None:
        """
        Populates reverse XREFs based on forward jumps/calls.
        """
        for addr, node in self.instructions.items():
            for target in node.xrefs_to:
                if target in self.instructions:
                    self.instructions[target].xrefs_from.add(addr)
