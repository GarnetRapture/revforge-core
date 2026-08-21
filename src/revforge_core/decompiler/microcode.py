"""Microcode IR data models and operations for native decompilation."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


class MicroOp(str, Enum):
    NOP = "nop"
    ASSIGN = "assign"
    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"
    MOD = "mod"
    AND = "and"
    OR = "or"
    XOR = "xor"
    SHL = "shl"
    SHR = "shr"
    NEG = "neg"
    NOT = "not"
    LOAD = "load"
    STORE = "store"
    CALL = "call"
    RET = "ret"
    JUMP = "jump"
    CBRANCH = "cbranch"
    PHI = "phi"


@dataclass(frozen=True)
class MOperand:
    """Represents a variable, register, constant, or memory reference in Microcode IR."""

    name: str
    is_constant: bool = False
    const_val: int = 0
    is_memory: bool = False
    size: int = 8  # 1, 2, 4, 8 bytes

    @classmethod
    def reg(cls, name: str, size: int = 8) -> "MOperand":
        return cls(name=name.lower(), is_constant=False, size=size)

    @classmethod
    def imm(cls, val: int, size: int = 8) -> "MOperand":
        name = f"0x{val:X}" if val > 9 else str(val)
        return cls(name=name, is_constant=True, const_val=val, size=size)

    @classmethod
    def mem(cls, expr: str, size: int = 8) -> "MOperand":
        return cls(name=expr, is_memory=True, size=size)

    @classmethod
    def var(cls, name: str, version: int = 0, size: int = 8) -> "MOperand":
        vname = f"{name}_{version}" if version > 0 else name
        return cls(name=vname, is_constant=False, size=size)

    def __str__(self) -> str:
        return self.name


@dataclass
class MicroInsn:
    """A single three-address or functional Microcode instruction."""

    op: MicroOp
    dst: Optional[MOperand] = None
    src1: Optional[MOperand] = None
    src2: Optional[MOperand] = None
    target_block: Optional[str] = None
    orig_va: int = 0
    phi_args: Dict[str, MOperand] = field(default_factory=dict)  # block_id -> operand

    def __str__(self) -> str:
        if self.op == MicroOp.ASSIGN:
            return f"{self.dst} = {self.src1}"
        elif self.op in (MicroOp.ADD, MicroOp.SUB, MicroOp.MUL, MicroOp.DIV, MicroOp.MOD, MicroOp.AND, MicroOp.OR, MicroOp.XOR, MicroOp.SHL, MicroOp.SHR):
            op_sym = {
                MicroOp.ADD: "+", MicroOp.SUB: "-", MicroOp.MUL: "*", MicroOp.DIV: "/",
                MicroOp.MOD: "%", MicroOp.AND: "&", MicroOp.OR: "|", MicroOp.XOR: "^",
                MicroOp.SHL: "<<", MicroOp.SHR: ">>",
            }[self.op]
            return f"{self.dst} = {self.src1} {op_sym} {self.src2}"
        elif self.op == MicroOp.LOAD:
            return f"{self.dst} = *({self.src1})"
        elif self.op == MicroOp.STORE:
            return f"*({self.dst}) = {self.src1}"
        elif self.op == MicroOp.CALL:
            return f"{self.dst} = {self.src1}()" if self.dst else f"{self.src1}()"
        elif self.op == MicroOp.RET:
            return f"return {self.src1}" if self.src1 else "return"
        elif self.op == MicroOp.JUMP:
            return f"goto {self.target_block}"
        elif self.op == MicroOp.CBRANCH:
            return f"if ({self.src1} != 0) goto {self.target_block}"
        elif self.op == MicroOp.PHI:
            args_str = ", ".join(f"{b}: {v}" for b, v in self.phi_args.items())
            return f"{self.dst} = PHI({args_str})"
        return f"{self.op.value}"


@dataclass
class MicroBlock:
    """Basic block containing a sequential list of Microcode instructions."""

    id: str
    start_va: int
    end_va: int
    instructions: List[MicroInsn] = field(default_factory=list)
    predecessors: Set[str] = field(default_factory=set)
    successors: Set[str] = field(default_factory=set)


@dataclass
class MicroFunction:
    """Complete function representation composed of MicroBlocks and variables."""

    id: str
    name: str
    entry_va: int
    blocks: Dict[str, MicroBlock] = field(default_factory=dict)
    variables: Set[str] = field(default_factory=set)
