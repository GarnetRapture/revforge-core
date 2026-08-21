from __future__ import annotations

import re
from typing import TYPE_CHECKING, Dict, List, Optional


from revforge_core.binary.architecture import ArchitectureDescriptor, ArchitectureFamily
from revforge_core.ir.identifiers import make_reference_id
from revforge_core.ir.models import (
    BranchType,
    ExportIR,
    FunctionIR,
    ImportIR,
    InstructionIR,
    StringEntityIR,
    SymbolIR,
)
from revforge_core.ir.references import ReferenceIR, ReferenceType

if TYPE_CHECKING:
    from revforge_core.binary.loader import BinaryLoader


class XrefEngine:
    """Extracts, classifies, and indexes typed cross-references across code and data."""

    def __init__(
        self,
        arch: ArchitectureDescriptor,
        artifact_id: str,
        loader: Optional[BinaryLoader] = None,
    ):
        self.arch = arch
        self.artifact_id = artifact_id
        self.loader = loader

        self.references: Dict[str, ReferenceIR] = {}
        self.xrefs_to: Dict[str, List[ReferenceIR]] = {}

        self.xrefs_from: Dict[str, List[ReferenceIR]] = {}

    def extract_xrefs(
        self,
        instructions: Dict[str, InstructionIR] | List[InstructionIR],
        functions: Optional[Dict[str, FunctionIR] | List[FunctionIR]] = None,
        strings: Optional[Dict[str, StringEntityIR] | List[StringEntityIR]] = None,
        imports: Optional[List[ImportIR]] = None,
        exports: Optional[List[ExportIR]] = None,
        symbols: Optional[List[SymbolIR]] = None,
    ) -> Dict[str, ReferenceIR]:
        """Extract all cross-references across disassembled instructions and entities."""
        insn_map: Dict[str, InstructionIR] = (
            instructions if isinstance(instructions, dict) else {i.id: i for i in instructions}
        )
        fn_map: Dict[str, FunctionIR] = (
            functions if isinstance(functions, dict) else ({f.id: f for f in functions} if functions else {})
        )
        str_map: Dict[str, StringEntityIR] = (
            strings if isinstance(strings, dict) else ({s.id: s for s in strings} if strings else {})
        )
        imports = imports or []
        exports = exports or []
        symbols = symbols or []

        # Index targets by VA
        strings_by_va: Dict[int, StringEntityIR] = {s.va: s for s in str_map.values()}
        funcs_by_entry_va: Dict[int, FunctionIR] = {f.entry_va: f for f in fn_map.values()}

        imports_by_iat_va: Dict[int, ImportIR] = {
            imp.iat_va: imp for imp in imports if imp.iat_va is not None
        }

        # Track ADRP registers for ARM64 pairs: reg -> (page_base_va, instruction_va)
        adrp_state: Dict[int, int] = {}

        for insn in insn_map.values():

            from_id = insn.id
            from_va = insn.va
            from_rva = insn.rva

            # 1. Direct Calls & Jumps
            if insn.target_va is not None:
                target_va = insn.target_va
                target_rva = (
                    self.loader.address_space.va_to_rva(target_va)
                    if (self.loader and self.loader.address_space)
                    else target_va
                )

                if insn.is_call:
                    to_id = funcs_by_entry_va[target_va].id if target_va in funcs_by_entry_va else f"va:0x{target_va:X}"
                    self._add_ref(from_id, to_id, ReferenceType.CALL, from_va, target_va, from_rva, target_rva)
                elif insn.branch_type in (BranchType.UNCONDITIONAL_JUMP, BranchType.CONDITIONAL_BRANCH):
                    to_id = f"va:0x{target_va:X}"
                    self._add_ref(from_id, to_id, ReferenceType.JUMP, from_va, target_va, from_rva, target_rva)

            # 2. String references and memory reads/writes via RIP-relative / literal / ADRP
            resolved_mem_targets = self._resolve_memory_references(insn, adrp_state)
            for target_va, ref_type in resolved_mem_targets:
                target_rva = (
                    self.loader.address_space.va_to_rva(target_va)
                    if (self.loader and self.loader.address_space)
                    else target_va
                )


                if target_va in strings_by_va:
                    str_entity = strings_by_va[target_va]
                    to_id = str_entity.id
                    self._add_ref(from_id, to_id, ReferenceType.STRING_REF, from_va, target_va, from_rva, target_rva)
                    if from_id not in str_entity.xref_from_ids:
                        str_entity.xref_from_ids.append(from_id)
                elif target_va in imports_by_iat_va:
                    imp = imports_by_iat_va[target_va]
                    to_id = imp.id
                    self._add_ref(from_id, to_id, ReferenceType.IMPORT_REF, from_va, target_va, from_rva, target_rva)
                elif target_va in funcs_by_entry_va:
                    func_obj = funcs_by_entry_va[target_va]
                    to_id = func_obj.id
                    self._add_ref(from_id, to_id, ReferenceType.FUNCTION_POINTER, from_va, target_va, from_rva, target_rva)
                else:
                    to_id = f"data:0x{target_va:X}"
                    self._add_ref(from_id, to_id, ref_type, from_va, target_va, from_rva, target_rva)

        return self.references

    def _resolve_memory_references(
        self,
        insn: InstructionIR,
        adrp_state: Dict[int, int],
    ) -> List[tuple[int, ReferenceType]]:
        """Resolve memory addresses targeted by instruction operands."""
        results: List[tuple[int, ReferenceType]] = []
        mnemonic = insn.mnemonic.lower()
        op_str = insn.op_str.lower()

        # x86 RIP-relative: e.g. [rip + 0x2034] or [rip - 0x10]
        if self.arch.family == ArchitectureFamily.X86:
            rip_match = re.search(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", op_str)
            if rip_match:
                sign = 1 if rip_match.group(1) == "+" else -1
                offset_val = int(rip_match.group(2), 0)
                next_insn_va = insn.va + insn.size
                target_va = next_insn_va + (sign * offset_val)

                ref_type = ReferenceType.READ
                if mnemonic.startswith("mov") and op_str.startswith("[rip"):
                    ref_type = ReferenceType.WRITE
                elif mnemonic.startswith("lea"):
                    ref_type = ReferenceType.ADDRESS_OF

                results.append((target_va, ref_type))

        # ARM64 ADRP + ADD / LDR resolution
        elif self.arch.family == ArchitectureFamily.ARM:
            if mnemonic == "adrp":
                # e.g. adrp x0, #0x400000
                m = re.search(r"(x\d+|w\d+),\s*#(0x[0-9a-fA-F]+|\d+)", op_str)
                if m:
                    reg_num = int(m.group(1)[1:])
                    page_addr = int(m.group(2), 0)
                    adrp_state[reg_num] = page_addr
            elif mnemonic in ("add", "ldr", "ldrb", "ldrh", "str", "strb", "strh"):
                # e.g. add x0, x0, #0x123 or ldr x1, [x0, #0x123]
                m = re.search(r"(x\d+|w\d+),\s*(?:\[)?(x\d+|w\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?", op_str)
                if m:
                    _dest_reg = int(m.group(1)[1:])
                    src_reg = int(m.group(2)[1:])

                    offset_val = int(m.group(3), 0) if m.group(3) else 0

                    if src_reg in adrp_state:
                        target_va = adrp_state[src_reg] + offset_val
                        ref_type = ReferenceType.WRITE if mnemonic.startswith("str") else ReferenceType.READ
                        results.append((target_va, ref_type))

        return results

    def _add_ref(
        self,
        from_id: str,
        to_id: str,
        ref_type: ReferenceType,
        from_va: int,
        to_va: int,
        from_rva: int,
        to_rva: int,
    ) -> None:
        ref_id = make_reference_id(self.artifact_id, from_id, to_id, ref_type.value)
        ref_ir = ReferenceIR(
            id=ref_id,
            artifact_id=self.artifact_id,
            from_id=from_id,
            to_id=to_id,
            ref_type=ref_type,
            from_va=from_va,
            to_va=to_va,
            from_rva=from_rva,
            to_rva=to_rva,
        )
        self.references[ref_id] = ref_ir

        if to_id not in self.xrefs_to:
            self.xrefs_to[to_id] = []
        self.xrefs_to[to_id].append(ref_ir)

        if from_id not in self.xrefs_from:
            self.xrefs_from[from_id] = []
        self.xrefs_from[from_id].append(ref_ir)
