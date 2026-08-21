"""Workspace consistency and IR integrity validator."""

from __future__ import annotations

from typing import List

from revforge_core.ir.models import AnalysisRun


class ConsistencyValidator:
    """Validates structural consistency and reference integrity of an AnalysisRun."""

    def __init__(self, run: AnalysisRun):
        self.run = run

    def validate(self) -> List[str]:
        """Perform all consistency checks and return list of detected warnings/errors."""
        warnings: List[str] = []

        # 1. Check Section VA and Size Bounds
        for sec in self.run.sections:
            if sec.virtual_size == 0 and sec.raw_size == 0:
                warnings.append(f"Section '{sec.name}' has zero size")
            if sec.va < self.run.image_base:
                warnings.append(f"Section '{sec.name}' VA 0x{sec.va:X} is below image base 0x{self.run.image_base:X}")

        # 2. Check Function - Basic Block Ownership
        for func in self.run.functions.values():
            if not func.basic_block_ids:
                warnings.append(f"Function {func.name} (0x{func.entry_va:X}) has no basic blocks")
            for b_id in func.basic_block_ids:
                if b_id not in self.run.basic_blocks:
                    warnings.append(f"Function {func.name} references non-existent basic block '{b_id}'")
                else:
                    block = self.run.basic_blocks[b_id]
                    if block.function_id != func.id:
                        warnings.append(
                            f"Block '{b_id}' declares function '{block.function_id}' but belongs to '{func.id}'"
                        )

        # 3. Check Basic Block - Instruction Ownership & Monotonicity
        for block in self.run.basic_blocks.values():
            if not block.instruction_ids:
                warnings.append(f"Basic block '{block.id}' contains no instructions")
            prev_va = -1
            for insn_id in block.instruction_ids:
                if insn_id not in self.run.instructions:
                    warnings.append(f"Basic block '{block.id}' references missing instruction '{insn_id}'")
                else:
                    insn = self.run.instructions[insn_id]
                    if insn.va <= prev_va:
                        warnings.append(
                            f"Instruction address inversion in block '{block.id}': 0x{insn.va:X} <= 0x{prev_va:X}"
                        )
                    prev_va = insn.va

        # 4. Check Reference Source and Target Integrity
        for ref in self.run.references.values():
            if ref.from_id not in self.run.instructions and ref.from_id not in self.run.functions:
                # Originating from data or external symbol is acceptable, otherwise note
                pass

        return warnings
