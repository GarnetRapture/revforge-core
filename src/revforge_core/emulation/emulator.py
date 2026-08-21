"""Instruction interpreter and mini CPU emulator."""

from __future__ import annotations

import re
from typing import Optional, Tuple
import capstone

from revforge_core.emulation.cpu import VirtualCPU


class MiniEmulator:
    """Lightweight instruction-level emulator for unpacking stubs and deobfuscation analysis."""

    def __init__(self, cpu: Optional[VirtualCPU] = None, bits: int = 64):
        self.cpu = cpu or VirtualCPU(bits=bits)
        self.bits = bits
        cs_mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
        self.cs.detail = True
        self.executed_instructions: int = 0

    def step(self) -> bool:
        """Fetch, decode, and execute a single instruction at current RIP/EIP."""
        curr_ip = self.cpu.ip
        code = self.cpu.read_bytes(curr_ip, 15)
        if not code or all(b == 0 for b in code):
            return False

        disasms = list(self.cs.disasm(code, curr_ip))
        if not disasms:
            return False

        insn = disasms[0]
        self.cpu.ip += insn.size
        self.executed_instructions += 1

        return self._execute_instruction(insn)

    def run(self, max_instructions: int = 100000) -> int:
        """Run emulation until halt, invalid instruction, or max count reached."""
        count = 0
        while count < max_instructions:
            if not self.step():
                break
            count += 1
        return count

    def _execute_instruction(self, insn: capstone.CsInsn) -> bool:
        mnemonic = insn.mnemonic.lower()
        op_str = insn.op_str.strip()

        # Simple operand splitting
        ops = [op.strip() for op in op_str.split(",")] if op_str else []

        if mnemonic == "nop":
            return True

        if mnemonic == "mov":
            if len(ops) == 2:
                val = self._eval_operand(ops[1])
                self._write_operand(ops[0], val)
            return True

        if mnemonic in ("movzx", "movsx"):
            if len(ops) == 2:
                val = self._eval_operand(ops[1])
                self._write_operand(ops[0], val)
            return True

        if mnemonic == "lea":
            if len(ops) == 2:
                addr = self._eval_effective_address(ops[1])
                self._write_operand(ops[0], addr)
            return True

        if mnemonic == "push":
            if len(ops) == 1:
                val = self._eval_operand(ops[0])
                self.cpu.push(val)
            return True

        if mnemonic == "pop":
            if len(ops) == 1:
                val = self.cpu.pop()
                self._write_operand(ops[0], val)
            return True

        if mnemonic == "add":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                op2 = self._eval_operand(ops[1])
                res = op1 + op2
                self.cpu.set_flags_arithmetic(res, op1, op2)
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "sub":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                op2 = self._eval_operand(ops[1])
                res = op1 - op2
                self.cpu.set_flags_arithmetic(res, op1, op2)
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "inc":
            if len(ops) == 1:
                op1 = self._eval_operand(ops[0])
                res = op1 + 1
                self.cpu.set_flags_arithmetic(res, op1, 1)
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "dec":
            if len(ops) == 1:
                op1 = self._eval_operand(ops[0])
                res = op1 - 1
                self.cpu.set_flags_arithmetic(res, op1, 1)
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "xor":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                op2 = self._eval_operand(ops[1])
                res = op1 ^ op2
                self.cpu.zf = (res == 0)
                self.cpu.cf = False
                self.cpu.of = False
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "and":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                op2 = self._eval_operand(ops[1])
                res = op1 & op2
                self.cpu.zf = (res == 0)
                self.cpu.cf = False
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "or":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                op2 = self._eval_operand(ops[1])
                res = op1 | op2
                self.cpu.zf = (res == 0)
                self.cpu.cf = False
                self._write_operand(ops[0], res)
            return True

        if mnemonic in ("shl", "sal"):
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                shift = self._eval_operand(ops[1]) & 0x3F
                res = op1 << shift
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "shr":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                shift = self._eval_operand(ops[1]) & 0x3F
                res = op1 >> shift
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "rol":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                shift = self._eval_operand(ops[1]) & 0x7
                res = ((op1 << shift) | (op1 >> (8 - shift))) & 0xFF
                self._write_operand(ops[0], res)
            return True

        if mnemonic == "ror":
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                shift = self._eval_operand(ops[1]) & 0x7
                res = ((op1 >> shift) | (op1 << (8 - shift))) & 0xFF
                self._write_operand(ops[0], res)
            return True

        if mnemonic in ("cmp", "test"):
            if len(ops) == 2:
                op1 = self._eval_operand(ops[0])
                op2 = self._eval_operand(ops[1])
                res = (op1 - op2) if mnemonic == "cmp" else (op1 & op2)
                self.cpu.zf = (res == 0)
                self.cpu.sf = (res < 0)
                self.cpu.cf = (op1 < op2) if mnemonic == "cmp" else False
            return True

        # Branches
        if mnemonic == "jmp":
            if len(ops) == 1:
                target = self._eval_operand(ops[0])
                self.cpu.ip = target
            return True

        if mnemonic in ("jz", "je"):
            if len(ops) == 1 and self.cpu.zf:
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic in ("jnz", "jne"):
            if len(ops) == 1 and not self.cpu.zf:
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic in ("jl", "jnge"):
            if len(ops) == 1 and (self.cpu.sf != self.cpu.of):
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic in ("jle", "jng"):
            if len(ops) == 1 and (self.cpu.zf or (self.cpu.sf != self.cpu.of)):
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic in ("jg", "jnle"):
            if len(ops) == 1 and (not self.cpu.zf and (self.cpu.sf == self.cpu.of)):
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic in ("jge", "jnl"):
            if len(ops) == 1 and (self.cpu.sf == self.cpu.of):
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic == "loop":
            rcx = self.cpu.get_reg("rcx") - 1
            self.cpu.set_reg("rcx", rcx)
            if rcx != 0 and len(ops) == 1:
                self.cpu.ip = self._eval_operand(ops[0])
            return True

        if mnemonic == "call":
            if len(ops) == 1:
                target = self._eval_operand(ops[0])
                self.cpu.push(self.cpu.ip)
                self.cpu.ip = target
            return True

        if mnemonic == "ret":
            self.cpu.ip = self.cpu.pop()
            return True

        return True

    def _eval_operand(self, op: str) -> int:
        """Evaluate an operand expression: immediate, register, or memory reference."""
        clean = op.strip()

        # Immediate hex/dec integer
        if clean.startswith("0x") or clean.startswith("-0x"):
            return int(clean, 16)
        if clean.isdigit() or (clean.startswith("-") and clean[1:].isdigit()):
            return int(clean, 10)

        # Memory reference [ ... ]
        if "[" in clean and "]" in clean:
            addr = self._eval_effective_address(clean)
            size = self._determine_mem_size(clean)
            return self.cpu.read_int(addr, size)

        # Register
        return self.cpu.get_reg(clean)

    def _write_operand(self, op: str, val: int) -> None:
        """Write value to register or memory destination operand."""
        clean = op.strip()
        if "[" in clean and "]" in clean:
            addr = self._eval_effective_address(clean)
            size = self._determine_mem_size(clean)
            self.cpu.write_int(addr, val, size)
        else:
            self.cpu.set_reg(clean, val)

    def _eval_effective_address(self, op: str) -> int:
        """Compute effective address inside brackets [base + index*scale + disp]."""
        m = re.search(r"\[(.*)\]", op)
        if not m:
            return 0
        expr = m.group(1).strip()

        # Clean rip-relative offset: e.g. rip + 0x1000
        tokens = re.split(r"(\+|\-|\*)", expr)
        total = 0
        curr_sign = 1
        i = 0
        while i < len(tokens):
            tok = tokens[i].strip()
            if not tok:
                i += 1
                continue
            if tok == "+":
                curr_sign = 1
            elif tok == "-":
                curr_sign = -1
            else:
                val = 0
                if tok.startswith("0x") or tok.startswith("-0x"):
                    val = int(tok, 16)
                elif tok.isdigit() or (tok.startswith("-") and tok[1:].isdigit()):
                    val = int(tok, 10)
                else:
                    # Register
                    val = self.cpu.get_reg(tok)
                total += curr_sign * val
            i += 1

        return total & self.cpu.mask

    def _determine_mem_size(self, op: str) -> int:
        clean = op.lower()
        if "byte ptr" in clean:
            return 1
        if "word ptr" in clean:
            return 2
        if "dword ptr" in clean:
            return 4
        if "qword ptr" in clean:
            return 8
        return 8 if self.bits == 64 else 4
