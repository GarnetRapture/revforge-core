"""Translates canonical InstructionIR and BasicBlockIR into Microcode IR."""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set

from revforge_core.decompiler.microcode import (
    MicroBlock,
    MicroFunction,
    MicroInsn,
    MicroOp,
    MOperand,
)
from revforge_core.ir.models import BasicBlockIR, BranchType, FunctionIR, InstructionIR


class MicrocodeTranslator:
    """Converts disassembled binary functions and basic blocks into Microcode IR."""

    @classmethod
    def translate_function(
        cls,
        func: FunctionIR,
        blocks: Dict[str, BasicBlockIR],
        instructions: Dict[str, InstructionIR],
    ) -> MicroFunction:
        """Translate all basic blocks of a function into Microcode IR representation."""
        m_func = MicroFunction(
            id=func.id,
            name=func.name,
            entry_va=func.entry_va,
        )

        for b_id in func.basic_block_ids:
            block = blocks.get(b_id)
            if not block:
                continue

            m_block = MicroBlock(
                id=block.id,
                start_va=block.start_va,
                end_va=block.end_va,
                predecessors=set(block.predecessor_ids),
                successors=set(block.successor_ids),
            )

            for insn_id in block.instruction_ids:
                insn = instructions.get(insn_id)
                if not insn:
                    continue

                m_insns = cls._translate_instruction(insn, block)
                m_block.instructions.extend(m_insns)
                for mi in m_insns:
                    if mi.dst and not mi.dst.is_constant and not mi.dst.is_memory:
                        m_func.variables.add(mi.dst.name)

            m_func.blocks[m_block.id] = m_block

        return m_func

    @classmethod
    def _translate_instruction(cls, insn: InstructionIR, block: BasicBlockIR) -> List[MicroInsn]:
        """Translate a single InstructionIR into one or more MicroInsns."""
        mnemonic = insn.mnemonic.lower()
        op_str = insn.op_str.strip()
        ops = [op.strip() for op in op_str.split(",")] if op_str else []
        res: List[MicroInsn] = []

        if mnemonic == "nop":
            res.append(MicroInsn(op=MicroOp.NOP, orig_va=insn.va))
            return res

        # Data Movement
        if mnemonic in ("mov", "movzx", "movsx"):
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                if dst.is_memory:
                    res.append(MicroInsn(op=MicroOp.STORE, dst=dst, src1=src, orig_va=insn.va))
                elif src.is_memory:
                    res.append(MicroInsn(op=MicroOp.LOAD, dst=dst, src1=src, orig_va=insn.va))
                else:
                    res.append(MicroInsn(op=MicroOp.ASSIGN, dst=dst, src1=src, orig_va=insn.va))
            return res

        if mnemonic == "lea":
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.ASSIGN, dst=dst, src1=src, orig_va=insn.va))
            return res

        # Arithmetic
        if mnemonic == "add":
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.ADD, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        if mnemonic == "sub":
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.SUB, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        if mnemonic == "inc":
            if len(ops) == 1:
                dst = cls._parse_operand(ops[0])
                res.append(MicroInsn(op=MicroOp.ADD, dst=dst, src1=dst, src2=MOperand.imm(1), orig_va=insn.va))
            return res

        if mnemonic == "dec":
            if len(ops) == 1:
                dst = cls._parse_operand(ops[0])
                res.append(MicroInsn(op=MicroOp.SUB, dst=dst, src1=dst, src2=MOperand.imm(1), orig_va=insn.va))
            return res

        if mnemonic in ("imul", "mul"):
            if len(ops) >= 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.MUL, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        # Bitwise
        if mnemonic == "xor":
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                if dst.name == src.name and not dst.is_memory:
                    # xor reg, reg is zero-assignment
                    res.append(MicroInsn(op=MicroOp.ASSIGN, dst=dst, src1=MOperand.imm(0), orig_va=insn.va))
                else:
                    res.append(MicroInsn(op=MicroOp.XOR, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        if mnemonic == "and":
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.AND, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        if mnemonic == "or":
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.OR, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        if mnemonic in ("shl", "sal"):
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.SHL, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        if mnemonic in ("shr", "sar"):
            if len(ops) == 2:
                dst = cls._parse_operand(ops[0])
                src = cls._parse_operand(ops[1])
                res.append(MicroInsn(op=MicroOp.SHR, dst=dst, src1=dst, src2=src, orig_va=insn.va))
            return res

        # Calls and Returns
        if mnemonic == "call":
            target = cls._parse_operand(ops[0]) if ops else MOperand.imm(0)
            res.append(MicroInsn(op=MicroOp.CALL, dst=MOperand.reg("rax"), src1=target, orig_va=insn.va))
            return res

        if mnemonic == "ret":
            res.append(MicroInsn(op=MicroOp.RET, src1=MOperand.reg("rax"), orig_va=insn.va))
            return res

        # Branches
        if mnemonic == "jmp":
            target_block = block.successor_ids[0] if block.successor_ids else None
            res.append(MicroInsn(op=MicroOp.JUMP, target_block=target_block, orig_va=insn.va))
            return res

        if insn.is_branch and insn.branch_type == BranchType.CONDITIONAL_BRANCH:
            target_block = block.successor_ids[0] if block.successor_ids else None
            res.append(
                MicroInsn(
                    op=MicroOp.CBRANCH,
                    src1=MOperand.var("cond_flags"),
                    target_block=target_block,
                    orig_va=insn.va,
                )
            )
            return res

        return res

    @classmethod
    def _parse_operand(cls, op: str) -> MOperand:
        """Parse raw operand string into typed MOperand."""
        clean = op.strip()

        # Immediate
        if clean.startswith("0x") or clean.startswith("-0x"):
            val = int(clean, 16)
            return MOperand.imm(val)
        if clean.isdigit() or (clean.startswith("-") and clean[1:].isdigit()):
            val = int(clean, 10)
            return MOperand.imm(val)

        # Memory reference [ ... ]
        if "[" in clean and "]" in clean:
            return MOperand.mem(clean)

        # Register / Variable
        return MOperand.reg(clean)
