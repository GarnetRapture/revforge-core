"""Static and semantic decryption loop code pattern detection from assembly and IR."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional

from revforge_core.ir.models import BasicBlockIR, FunctionIR, InstructionIR


class DecryptionLoopKind(str, Enum):
    XOR_DECRYPT_LOOP = "xor_decryption_loop"
    ROR_ROL_DECRYPT_LOOP = "ror_rol_decryption_loop"
    RC4_KSA_LOOP = "rc4_ksa_init_loop"
    RC4_PRGA_LOOP = "rc4_prga_stream_loop"
    AES_NI_ROUND_SEQUENCE = "aes_ni_round_sequence"


@dataclass(frozen=True)
class DecryptionLoopFinding:
    kind: DecryptionLoopKind
    function_id: str
    entry_va: int
    loop_start_va: int
    loop_end_va: int
    confidence: float
    description: str


class DecryptionCodePatternDetector:
    """Analyzes disassembled functions and control flow graphs for runtime decryption routines."""

    def __init__(
        self,
        functions: Dict[str, FunctionIR],
        blocks: Dict[str, BasicBlockIR],
        instructions: Dict[str, InstructionIR],
    ):
        self.functions = functions
        self.blocks = blocks
        self.instructions = instructions

    def scan_all_functions(self) -> List[DecryptionLoopFinding]:
        """Scan all functions in the analysis database for cryptographic decryption loops."""
        findings: List[DecryptionLoopFinding] = []
        for func in self.functions.values():
            findings.extend(self.scan_function(func))
        return findings

    def scan_function(self, func: FunctionIR) -> List[DecryptionLoopFinding]:
        """Scan a single function for decryption loops and cryptographic instruction patterns."""
        findings: List[DecryptionLoopFinding] = []

        func_blocks = [self.blocks[b_id] for b_id in func.basic_block_ids if b_id in self.blocks]

        # 1. AES-NI Instruction Sequence Scan
        aes_ni_insns = []
        for b in func_blocks:
            for i_id in b.instruction_ids:
                insn = self.instructions.get(i_id)
                if insn and insn.mnemonic.lower() in (
                    "aesenc", "aesenclast", "aesdec", "aesdeclast", "aeskeygenassist", "aesimc"
                ):
                    aes_ni_insns.append(insn)

        if aes_ni_insns:
            findings.append(
                DecryptionLoopFinding(
                    kind=DecryptionLoopKind.AES_NI_ROUND_SEQUENCE,
                    function_id=func.id,
                    entry_va=func.entry_va,
                    loop_start_va=aes_ni_insns[0].va,
                    loop_end_va=aes_ni_insns[-1].va,
                    confidence=0.99,
                    description=f"Hardware-accelerated AES-NI round sequence ({len(aes_ni_insns)} instructions)",
                )
            )

        # 2. Control Flow Loop Back-edge Analysis
        for block in func_blocks:
            # Check if block has a back-edge to itself or predecessor
            for succ_id in block.successor_ids:
                succ_block = self.blocks.get(succ_id)
                if not succ_block:
                    continue

                # Back-edge detected (loop)
                if succ_block.start_va <= block.start_va:
                    loop_finding = self._analyze_loop(func, succ_block, block)
                    if loop_finding:
                        findings.append(loop_finding)

        return findings

    def _analyze_loop(
        self,
        func: FunctionIR,
        header_block: BasicBlockIR,
        latch_block: BasicBlockIR,
    ) -> Optional[DecryptionLoopFinding]:
        """Inspect instructions within a loop body to classify decryption routines."""
        # Collect instructions in loop
        insns: List[InstructionIR] = []
        for b_id in func.basic_block_ids:
            b = self.blocks.get(b_id)
            if b and header_block.start_va <= b.start_va <= latch_block.start_va:
                for i_id in b.instruction_ids:
                    insn = self.instructions.get(i_id)
                    if insn:
                        insns.append(insn)

        if not insns:
            return None

        has_xor = False
        has_ror_rol = False
        has_memory_write = False
        has_inc_dec = False
        has_mod_256 = False

        for insn in insns:
            mnem = insn.mnemonic.lower()
            op_str = insn.op_str.lower()

            if mnem == "xor":
                # Check for XOR with memory or reg (excluding xor reg, reg zeroing)
                ops = [o.strip() for o in op_str.split(",")]
                if len(ops) == 2 and ops[0] != ops[1]:
                    has_xor = True

            if mnem in ("ror", "rol"):
                has_ror_rol = True

            if "[" in op_str and "]" in op_str:
                # Check if it's destination memory write
                if mnem in ("mov", "xor", "add", "sub", "ror", "rol", "stosb", "stosd", "stosq"):
                    has_memory_write = True

            if mnem in ("inc", "dec", "add", "sub"):
                has_inc_dec = True

            if "0xff" in op_str or "255" in op_str or "%" in op_str:
                has_mod_256 = True

        # Classify Loop
        if has_xor and (has_memory_write or has_inc_dec):
            if has_mod_256:
                return DecryptionLoopFinding(
                    kind=DecryptionLoopKind.RC4_PRGA_LOOP,
                    function_id=func.id,
                    entry_va=func.entry_va,
                    loop_start_va=header_block.start_va,
                    loop_end_va=latch_block.end_va,
                    confidence=0.92,
                    description=f"RC4 PRGA keystream stream decryption loop in {func.name}",
                )
            else:
                return DecryptionLoopFinding(
                    kind=DecryptionLoopKind.XOR_DECRYPT_LOOP,
                    function_id=func.id,
                    entry_va=func.entry_va,
                    loop_start_va=header_block.start_va,
                    loop_end_va=latch_block.end_va,
                    confidence=0.88,
                    description=f"In-place XOR payload buffer decryption loop in {func.name}",
                )

        if has_ror_rol and (has_memory_write or has_inc_dec):
            return DecryptionLoopFinding(
                kind=DecryptionLoopKind.ROR_ROL_DECRYPT_LOOP,
                function_id=func.id,
                entry_va=func.entry_va,
                loop_start_va=header_block.start_va,
                loop_end_va=latch_block.end_va,
                confidence=0.85,
                description=f"Bitwise ROR/ROL rotation decryption loop in {func.name}",
            )

        return None
