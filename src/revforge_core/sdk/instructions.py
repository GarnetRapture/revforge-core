"""RevForge Core SDK Disassembly and Instruction Inspection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from revforge_core.sdk.session import BADADDR, AnalysisSession


@dataclass
class InstructionDescriptor:
    """Represents a decoded disassembly instruction."""

    ea: int = BADADDR
    size: int = 0
    mnemonic: str = ""
    op_str: str = ""
    bytes_hex: str = ""

    def get_canon_mnem(self) -> str:
        return self.mnemonic


def decode_instruction(ea: int) -> Optional[InstructionDescriptor]:
    """Retrieve the decoded instruction at the specified address."""
    session = AnalysisSession.get()
    if not session.run:
        return None

    for item in session.run.instructions.values():
        if item.va == ea:
            return InstructionDescriptor(
                ea=item.va,
                size=item.size,
                mnemonic=item.mnemonic,
                op_str=item.op_str,
                bytes_hex=item.bytes_hex,
            )

    return None


def disasm_line(ea: int) -> Optional[str]:
    """Format instruction into human-readable disassembly text."""
    insn = decode_instruction(ea)
    if insn:
        return f"{insn.mnemonic:<8} {insn.op_str}"
    return None
