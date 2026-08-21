"""Multi-architecture disassembler engine backed by Capstone.

Accurately classifies branch instructions, computes target addresses, detects
calls and returns, and emits canonical InstructionIR entities across x86,
x86-64, ARM, and ARM64.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Iterator, List, Optional

import capstone

from revforge_core.binary.architecture import ArchitectureDescriptor, ArchitectureFamily
from revforge_core.core.errors import InvalidAddressError, MemoryAccessError
from revforge_core.ir.identifiers import make_instruction_id
from revforge_core.ir.models import BranchType, InstructionIR

if TYPE_CHECKING:
    from revforge_core.binary.loader import BinaryLoader


class MultiArchDisassembler:
    """Disassembler configured by architecture descriptor operating over bytes or memory."""

    def __init__(self, arch: ArchitectureDescriptor):
        self.arch = arch
        self.cs = capstone.Cs(arch.capstone_arch, arch.capstone_mode)
        self.cs.detail = True

    def disassemble(
        self,
        code: bytes,
        start_va: int,
        start_rva: int,
        artifact_id: str,
    ) -> List[InstructionIR]:
        """Disassemble raw byte buffer starting at specified virtual address."""
        instructions: List[InstructionIR] = []
        for insn in self.cs.disasm(code, start_va):
            rva = start_rva + (insn.address - start_va)
            insn_id = make_instruction_id(artifact_id, rva)
            branch_type, target_va = self._classify_branch(insn)

            ir = InstructionIR(
                id=insn_id,
                artifact_id=artifact_id,
                va=insn.address,
                rva=rva,
                size=insn.size,
                bytes_hex=insn.bytes.hex(),
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                branch_type=branch_type,
                target_va=target_va,
                is_call=branch_type == BranchType.CALL,
                is_return=branch_type == BranchType.RETURN,
                is_branch=branch_type in (
                    BranchType.CONDITIONAL_BRANCH,
                    BranchType.UNCONDITIONAL_JUMP,
                    BranchType.INDIRECT_JUMP,
                ),
            )
            instructions.append(ir)
        return instructions

    def _classify_branch(self, insn: capstone.CsInsn) -> tuple[BranchType, Optional[int]]:
        """Classify branch instruction and extract target VA."""
        # x86 / x86_64
        if self.arch.family == ArchitectureFamily.X86:
            groups = insn.groups
            if capstone.CS_GRP_CALL in groups or insn.mnemonic == "call":
                target = self._extract_x86_imm_target(insn)
                return BranchType.CALL, target
            if capstone.CS_GRP_RET in groups or insn.mnemonic.startswith("ret"):
                return BranchType.RETURN, None
            if capstone.CS_GRP_JUMP in groups or insn.mnemonic.startswith("j"):
                if insn.mnemonic == "jmp":
                    target = self._extract_x86_imm_target(insn)
                    return (
                        BranchType.UNCONDITIONAL_JUMP
                        if target is not None
                        else BranchType.INDIRECT_JUMP,
                        target,
                    )
                else:
                    target = self._extract_x86_imm_target(insn)
                    return BranchType.CONDITIONAL_BRANCH, target

        # ARM / AArch64
        elif self.arch.family == ArchitectureFamily.ARM:
            mnem = insn.mnemonic.lower()
            if mnem in ("bl", "blx", "blr"):
                target = self._extract_arm_imm_target(insn)
                return BranchType.CALL, target
            if mnem in ("ret", "bx lr"):
                return BranchType.RETURN, None
            if mnem in ("b", "b.eq", "b.ne", "b.gt", "b.lt", "b.ge", "b.le", "cbz", "cbnz", "tbz", "tbnz"):
                target = self._extract_arm_imm_target(insn)
                if mnem == "b":
                    return BranchType.UNCONDITIONAL_JUMP, target
                return BranchType.CONDITIONAL_BRANCH, target
            if mnem in ("br", "bx"):
                return BranchType.INDIRECT_JUMP, None

        return BranchType.NONE, None

    def _extract_x86_imm_target(self, insn: capstone.CsInsn) -> Optional[int]:
        if len(insn.operands) > 0 and insn.operands[0].type == capstone.x86.X86_OP_IMM:
            return insn.operands[0].imm
        return None

    def _extract_arm_imm_target(self, insn: capstone.CsInsn) -> Optional[int]:
        if hasattr(capstone, "arm64") and hasattr(insn, "operands"):
            for op in insn.operands:
                if op.type == capstone.arm64.ARM64_OP_IMM:
                    return op.imm
        return None


class FastDisassembler:
    """High-precision disassembler using architecture-tuned Capstone configurations."""

    def __init__(self, loader: BinaryLoader, arch: ArchitectureDescriptor, artifact_id: str = ""):
        self.loader = loader
        self.arch = arch
        self.artifact_id = artifact_id
        self.engine = MultiArchDisassembler(arch)
        self.cs = self.engine.cs


    def disassemble_range(self, start_va: int, size: int) -> List[InstructionIR]:
        """Disassemble a virtual address range into a list of InstructionIRs."""
        if size <= 0:
            return []

        # Bound size to remaining section span
        for sec in self.loader.sections.values():
            if sec.contains_va(start_va):
                avail = max(sec.virtual_size, sec.raw_size) - (start_va - sec.va)
                if avail <= 0:
                    return []
                size = min(size, avail)
                break

        try:
            code = self.loader.read_memory(start_va, size)
        except (InvalidAddressError, MemoryAccessError):
            return []

        instructions: List[InstructionIR] = []
        for insn in self.cs.disasm(code, start_va):
            ir = self._convert_to_ir(insn)
            instructions.append(ir)

        return instructions


    def disassemble_stream(self, start_va: int, size: int) -> Iterator[InstructionIR]:
        """Stream disassembled instructions from a memory slice."""
        if size <= 0:
            return

        try:
            code = self.loader.read_memory(start_va, size)
        except (InvalidAddressError, MemoryAccessError):
            return

        for insn in self.cs.disasm(code, start_va):
            yield self._convert_to_ir(insn)

    def _convert_to_ir(self, insn: capstone.CsInsn) -> InstructionIR:
        """Extract full metadata and branch properties from a Capstone instruction."""
        rva = self.loader.address_space.va_to_rva(insn.address) if self.loader.address_space else insn.address
        file_offset = None
        if self.loader.address_space:
            try:
                file_offset = self.loader.address_space.va_to_offset(insn.address)
            except Exception:
                file_offset = None

        insn_id = make_instruction_id(self.artifact_id, rva)

        branch_type, target_va = self._analyze_branch(insn)
        is_call = branch_type in (BranchType.CALL, BranchType.INDIRECT_CALL)
        is_ret = branch_type == BranchType.RETURN
        is_branch = branch_type != BranchType.NONE

        return InstructionIR(
            id=insn_id,
            artifact_id=self.artifact_id,
            va=insn.address,
            rva=rva,
            file_offset=file_offset,
            size=insn.size,
            mnemonic=insn.mnemonic,
            op_str=insn.op_str,
            bytes_hex=insn.bytes.hex(),
            branch_type=branch_type,
            target_va=target_va,
            is_branch=is_branch,
            is_call=is_call,
            is_ret=is_ret,
        )

    def _analyze_branch(self, insn: capstone.CsInsn) -> tuple[BranchType, Optional[int]]:
        """Identify branch semantics and resolve direct immediate target virtual addresses."""
        mnemonic = insn.mnemonic.lower()
        branch_type = BranchType.NONE
        target_va: Optional[int] = None

        if self.arch.family == ArchitectureFamily.X86:
            # x86 / x86-64 branch classification
            if capstone.CS_GRP_CALL in insn.groups:
                branch_type = BranchType.CALL
                if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                    target_va = insn.operands[0].imm
                elif insn.operands and insn.operands[0].type == capstone.x86.X86_OP_REG:
                    branch_type = BranchType.INDIRECT_CALL
                elif insn.operands and insn.operands[0].type == capstone.x86.X86_OP_MEM:
                    branch_type = BranchType.INDIRECT_CALL
            elif capstone.CS_GRP_RET in insn.groups or capstone.CS_GRP_IRET in insn.groups or mnemonic in ("ret", "retn", "retf"):
                branch_type = BranchType.RETURN
            elif capstone.CS_GRP_JUMP in insn.groups:
                if mnemonic == "jmp":
                    branch_type = BranchType.UNCONDITIONAL_JUMP
                    if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                        target_va = insn.operands[0].imm
                    else:
                        branch_type = BranchType.INDIRECT_JUMP
                else:
                    branch_type = BranchType.CONDITIONAL_BRANCH
                    if insn.operands and insn.operands[0].type == capstone.x86.X86_OP_IMM:
                        target_va = insn.operands[0].imm
            elif mnemonic in ("ud2", "int3"):
                branch_type = BranchType.TRAP

        elif self.arch.family == ArchitectureFamily.ARM:
            # ARM / ARM64 branch classification
            if mnemonic in ("bl", "blr"):
                if mnemonic == "bl":
                    branch_type = BranchType.CALL
                    if insn.operands and insn.operands[0].type == capstone.arm64.ARM64_OP_IMM:
                        target_va = insn.operands[0].imm
                    elif insn.operands and insn.operands[0].type == capstone.arm.ARM_OP_IMM:
                        target_va = insn.operands[0].imm
                else:
                    branch_type = BranchType.INDIRECT_CALL
            elif mnemonic in ("ret", "eret") or (mnemonic == "bx" and "lr" in insn.op_str.lower()):
                branch_type = BranchType.RETURN
            elif mnemonic in ("b", "bx", "br"):
                if mnemonic == "b":
                    branch_type = BranchType.UNCONDITIONAL_JUMP
                    if insn.operands and insn.operands[0].type == capstone.arm64.ARM64_OP_IMM:
                        target_va = insn.operands[0].imm
                    elif insn.operands and insn.operands[0].type == capstone.arm.ARM_OP_IMM:
                        target_va = insn.operands[0].imm
                else:
                    branch_type = BranchType.INDIRECT_JUMP
            elif mnemonic.startswith("b.") or mnemonic in ("cbz", "cbnz", "tbz", "tbnz", "beq", "bne", "bgt", "blt", "bge", "ble"):
                branch_type = BranchType.CONDITIONAL_BRANCH
                # Find last immediate operand which is usually the target VA
                for op in reversed(insn.operands):
                    if hasattr(op, "type") and hasattr(op, "imm"):
                        if op.type in (capstone.arm64.ARM64_OP_IMM, capstone.arm.ARM_OP_IMM):
                            target_va = op.imm
                            break
            elif mnemonic in ("udf", "brk", "svc", "hlt"):
                branch_type = BranchType.TRAP

        return branch_type, target_va

