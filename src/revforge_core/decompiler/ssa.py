"""Static Single Assignment (SSA) transformation and Phi-node insertion."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Set

from revforge_core.decompiler.microcode import (
    MicroBlock,
    MicroFunction,
    MicroInsn,
    MicroOp,
    MOperand,
)


class SSAEngine:
    """Transforms Microcode IR into Static Single Assignment (SSA) form."""

    def __init__(self, func: MicroFunction):
        self.func = func
        self.dom_tree: Dict[str, Set[str]] = {}
        self.dom_frontiers: Dict[str, Set[str]] = {}

    def transform(self) -> MicroFunction:
        """Perform full SSA conversion: compute dominance, insert Phi nodes, and rename variables."""
        if not self.func.blocks:
            return self.func

        self._compute_dominance()
        self._compute_dominance_frontiers()
        self._insert_phi_nodes()
        self._rename_variables()

        return self.func

    def _compute_dominance(self) -> None:
        """Compute dominator sets for all blocks using iterative fixed-point algorithm."""
        all_blocks = set(self.func.blocks.keys())
        entry_id = next(iter(self.func.blocks.keys()))

        self.dom_tree = {b_id: set(all_blocks) for b_id in all_blocks}
        self.dom_tree[entry_id] = {entry_id}

        changed = True
        while changed:
            changed = False
            for b_id, block in self.func.blocks.items():
                if b_id == entry_id:
                    continue

                preds = block.predecessors
                if not preds:
                    new_dom = {b_id}
                else:
                    new_dom = set(all_blocks)
                    for p in preds:
                        if p in self.dom_tree:
                            new_dom &= self.dom_tree[p]
                    new_dom.add(b_id)

                if new_dom != self.dom_tree[b_id]:
                    self.dom_tree[b_id] = new_dom
                    changed = True

    def _compute_dominance_frontiers(self) -> None:
        """Compute dominance frontiers for every block."""
        self.dom_frontiers = {b_id: set() for b_id in self.func.blocks}

        for b_id, block in self.func.blocks.items():
            if len(block.predecessors) >= 2:
                for p in block.predecessors:
                    runner = p
                    while runner in self.dom_tree and runner not in (self.dom_tree[b_id] - {b_id}):
                        self.dom_frontiers[runner].add(b_id)
                        # Climb up immediate dominators
                        imm_dom = self._get_idom(runner)
                        if not imm_dom or imm_dom == runner:
                            break
                        runner = imm_dom

    def _get_idom(self, block_id: str) -> Optional[str]:
        """Find immediate dominator of a block."""
        doms = self.dom_tree.get(block_id, set()) - {block_id}
        if not doms:
            return None
        # The idom is the dominator that is strictly dominated by all other dominators
        for d in doms:
            if self.dom_tree[d] == doms:
                return d
        return next(iter(doms))

    def _insert_phi_nodes(self) -> None:
        """Insert Phi functions at iterated dominance frontiers for variables assigned in multiple blocks."""
        var_defs: Dict[str, Set[str]] = defaultdict(set)

        for b_id, block in self.func.blocks.items():
            for insn in block.instructions:
                if insn.dst and not insn.dst.is_constant and not insn.dst.is_memory:
                    var_defs[insn.dst.name].add(b_id)

        for var_name, def_blocks in var_defs.items():
            work_list = list(def_blocks)
            has_phi: Set[str] = set()

            while work_list:
                d_block = work_list.pop(0)
                for df in self.dom_frontiers.get(d_block, set()):
                    if df not in has_phi:
                        has_phi.add(df)
                        phi_insn = MicroInsn(
                            op=MicroOp.PHI,
                            dst=MOperand.reg(var_name),
                            phi_args={p: MOperand.reg(var_name) for p in self.func.blocks[df].predecessors},
                        )
                        self.func.blocks[df].instructions.insert(0, phi_insn)
                        if df not in def_blocks:
                            work_list.append(df)

    def _rename_variables(self) -> None:
        """Rename variable definitions and uses to unique SSA version counters."""
        counters: Dict[str, int] = defaultdict(int)
        stacks: Dict[str, List[int]] = defaultdict(list)

        entry_id = next(iter(self.func.blocks.keys()))
        self._rename_block(entry_id, counters, stacks, set())

    def _rename_block(
        self,
        b_id: str,
        counters: Dict[str, int],
        stacks: Dict[str, List[int]],
        visited: Set[str],
    ) -> None:
        if b_id in visited or b_id not in self.func.blocks:
            return
        visited.add(b_id)
        block = self.func.blocks[b_id]
        pushed: Dict[str, int] = defaultdict(int)

        for insn in block.instructions:
            # 1. Rename uses
            if insn.op != MicroOp.PHI:
                if insn.src1 and not insn.src1.is_constant and not insn.src1.is_memory:
                    name = insn.src1.name
                    if stacks[name]:
                        insn.src1 = MOperand.var(name, stacks[name][-1], insn.src1.size)
                if insn.src2 and not insn.src2.is_constant and not insn.src2.is_memory:
                    name = insn.src2.name
                    if stacks[name]:
                        insn.src2 = MOperand.var(name, stacks[name][-1], insn.src2.size)

            # 2. Rename definitions
            if insn.dst and not insn.dst.is_constant and not insn.dst.is_memory:
                name = insn.dst.name
                counters[name] += 1
                new_ver = counters[name]
                stacks[name].append(new_ver)
                pushed[name] += 1
                insn.dst = MOperand.var(name, new_ver, insn.dst.size)

        # 3. Update Phi args in successors
        for succ_id in block.successors:
            succ_block = self.func.blocks.get(succ_id)
            if not succ_block:
                continue
            for s_insn in succ_block.instructions:
                if s_insn.op == MicroOp.PHI and s_insn.dst:
                    base_name = s_insn.dst.name.split("_")[0]
                    if stacks[base_name]:
                        s_insn.phi_args[b_id] = MOperand.var(base_name, stacks[base_name][-1])

        # 4. Recurse down children in dominator tree
        for child_id in self.func.blocks:
            if child_id != b_id and self._get_idom(child_id) == b_id:
                self._rename_block(child_id, counters, stacks, visited)

        # 5. Pop stacks
        for name, count in pushed.items():
            for _ in range(count):
                if stacks[name]:
                    stacks[name].pop()
