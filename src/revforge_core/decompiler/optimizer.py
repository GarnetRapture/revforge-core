"""SSA optimization passes: Constant Folding, Copy Propagation, and Dead Code Elimination."""

from __future__ import annotations

from typing import Dict, List, Set

from revforge_core.decompiler.microcode import (
    MicroBlock,
    MicroFunction,
    MicroInsn,
    MicroOp,
    MOperand,
)


class SSAOptimizer:
    """Performs algebraic simplification, constant propagation, and dead code pruning on SSA Microcode."""

    def __init__(self, func: MicroFunction):
        self.func = func

    def optimize(self, passes: int = 3) -> MicroFunction:
        """Run iterative optimization passes until fixed point or max iterations."""
        for _ in range(passes):
            changed = False
            changed |= self._constant_folding_and_propagation()
            changed |= self._copy_propagation()
            changed |= self._dead_code_elimination()
            if not changed:
                break
        return self.func

    def _constant_folding_and_propagation(self) -> bool:
        """Evaluate constant expressions and propagate known constants to subsequent uses."""
        changed = False
        const_map: Dict[str, int] = {}

        for block in self.func.blocks.values():
            for insn in block.instructions:
                # 1. Propagate known constants to sources
                if insn.src1 and insn.src1.name in const_map:
                    insn.src1 = MOperand.imm(const_map[insn.src1.name], insn.src1.size)
                    changed = True
                if insn.src2 and insn.src2.name in const_map:
                    insn.src2 = MOperand.imm(const_map[insn.src2.name], insn.src2.size)
                    changed = True

                # 2. Fold constant arithmetic
                if (
                    insn.src1
                    and insn.src1.is_constant
                    and insn.src2
                    and insn.src2.is_constant
                    and insn.dst
                ):
                    v1 = insn.src1.const_val
                    v2 = insn.src2.const_val
                    res = None

                    if insn.op == MicroOp.ADD:
                        res = v1 + v2
                    elif insn.op == MicroOp.SUB:
                        res = v1 - v2
                    elif insn.op == MicroOp.MUL:
                        res = v1 * v2
                    elif insn.op == MicroOp.DIV and v2 != 0:
                        res = v1 // v2
                    elif insn.op == MicroOp.MOD and v2 != 0:
                        res = v1 % v2
                    elif insn.op == MicroOp.XOR:
                        res = v1 ^ v2
                    elif insn.op == MicroOp.AND:
                        res = v1 & v2
                    elif insn.op == MicroOp.OR:
                        res = v1 | v2

                    if res is not None:
                        insn.op = MicroOp.ASSIGN
                        insn.src1 = MOperand.imm(res, insn.dst.size)
                        insn.src2 = None
                        const_map[insn.dst.name] = res
                        changed = True

                # Record direct constant assignments
                if insn.op == MicroOp.ASSIGN and insn.src1 and insn.src1.is_constant and insn.dst:
                    const_map[insn.dst.name] = insn.src1.const_val

        return changed

    def _copy_propagation(self) -> bool:
        """Replace uses of aliased variables with their original source."""
        changed = False
        copy_map: Dict[str, MOperand] = {}

        for block in self.func.blocks.values():
            for insn in block.instructions:
                if (
                    insn.op == MicroOp.ASSIGN
                    and insn.dst
                    and insn.src1
                    and not insn.dst.is_memory
                    and not insn.src1.is_memory
                ):
                    copy_map[insn.dst.name] = insn.src1

        if not copy_map:
            return False

        for block in self.func.blocks.values():
            for insn in block.instructions:
                if insn.src1 and insn.src1.name in copy_map:
                    insn.src1 = copy_map[insn.src1.name]
                    changed = True
                if insn.src2 and insn.src2.name in copy_map:
                    insn.src2 = copy_map[insn.src2.name]
                    changed = True

        return changed

    def _dead_code_elimination(self) -> bool:
        """Remove instruction assignments whose destination variables are never used."""
        used_vars: Set[str] = set()

        # Collect all variable uses
        for block in self.func.blocks.values():
            for insn in block.instructions:
                if insn.src1 and not insn.src1.is_constant and not insn.src1.is_memory:
                    used_vars.add(insn.src1.name)
                if insn.src2 and not insn.src2.is_constant and not insn.src2.is_memory:
                    used_vars.add(insn.src2.name)
                if insn.op == MicroOp.PHI:
                    for arg in insn.phi_args.values():
                        if not arg.is_constant and not arg.is_memory:
                            used_vars.add(arg.name)

        changed = False
        for block in self.func.blocks.values():
            new_insns: List[MicroInsn] = []
            for insn in block.instructions:
                # Essential operations that must not be deleted
                is_essential = insn.op in (
                    MicroOp.CALL, MicroOp.STORE, MicroOp.RET, MicroOp.JUMP, MicroOp.CBRANCH
                )

                if is_essential:
                    new_insns.append(insn)
                elif insn.dst and insn.dst.name in used_vars:
                    new_insns.append(insn)
                else:
                    changed = True  # Pruned dead assignment

            block.instructions = new_insns

        return changed
