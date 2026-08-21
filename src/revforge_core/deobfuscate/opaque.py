"""Opaque predicate simplification and dead branch pruning."""

from __future__ import annotations

from typing import Dict, List, Set, Tuple

from revforge_core.ir.models import BasicBlockIR, BranchType, InstructionIR


class OpaquePredicateRemover:
    """Detects invariants and transforms bogus conditional branches into direct jumps."""

    def __init__(self, blocks: Dict[str, BasicBlockIR], instructions: Dict[str, InstructionIR]):
        self.blocks = dict(blocks)
        self.instructions = instructions

    def simplify_predicates(self) -> Tuple[Dict[str, BasicBlockIR], int]:
        """Identify always-true or always-false predicates and prune dead branches."""
        pruned_count = 0
        cleaned_blocks: Dict[str, BasicBlockIR] = {}

        for b_id, block in self.blocks.items():
            if len(block.instruction_ids) < 2:
                cleaned_blocks[b_id] = block
                continue

            last_insn = self.instructions.get(block.instruction_ids[-1])
            prev_insn = self.instructions.get(block.instruction_ids[-2])

            if not last_insn or not prev_insn:
                cleaned_blocks[b_id] = block
                continue

            # Pattern 1: xor reg, reg followed by jz / je (Always True jump)
            if prev_insn.mnemonic.lower() == "xor" and last_insn.mnemonic.lower() in ("jz", "je"):
                ops = [op.strip() for op in prev_insn.op_str.split(",")]
                if len(ops) == 2 and ops[0] == ops[1]:
                    # Target branch is ALWAYS taken
                    if len(block.successor_ids) >= 1:
                        target_id = block.successor_ids[0]
                        updated = BasicBlockIR(
                            id=block.id,
                            artifact_id=block.artifact_id,
                            function_id=block.function_id,
                            start_va=block.start_va,
                            end_va=block.end_va,
                            start_rva=block.start_rva,
                            end_rva=block.end_rva,
                            instruction_ids=block.instruction_ids,
                            predecessor_ids=block.predecessor_ids,
                            successor_ids=[target_id],
                            terminator_type=BranchType.UNCONDITIONAL_JUMP,
                        )
                        cleaned_blocks[b_id] = updated
                        pruned_count += 1
                        continue

            # Pattern 2: xor reg, reg followed by jnz / jne (Always False jump -> fallthrough only)
            if prev_insn.mnemonic.lower() == "xor" and last_insn.mnemonic.lower() in ("jnz", "jne"):
                ops = [op.strip() for op in prev_insn.op_str.split(",")]
                if len(ops) == 2 and ops[0] == ops[1]:
                    # Fallthrough branch is ALWAYS taken (2nd successor if present)
                    if len(block.successor_ids) >= 2:
                        fallthrough_id = block.successor_ids[1]
                        updated = BasicBlockIR(
                            id=block.id,
                            artifact_id=block.artifact_id,
                            function_id=block.function_id,
                            start_va=block.start_va,
                            end_va=block.end_va,
                            start_rva=block.start_rva,
                            end_rva=block.end_rva,
                            instruction_ids=block.instruction_ids,
                            predecessor_ids=block.predecessor_ids,
                            successor_ids=[fallthrough_id],
                            terminator_type=BranchType.UNCONDITIONAL_JUMP,
                        )
                        cleaned_blocks[b_id] = updated
                        pruned_count += 1
                        continue

            cleaned_blocks[b_id] = block

        # Remove unreachable orphan blocks
        reachable_ids = self._find_reachable_blocks(cleaned_blocks)
        final_blocks = {k: v for k, v in cleaned_blocks.items() if k in reachable_ids}

        return final_blocks, pruned_count

    def _find_reachable_blocks(self, blocks: Dict[str, BasicBlockIR]) -> Set[str]:
        if not blocks:
            return set()
        first_id = next(iter(blocks.keys()))
        visited: Set[str] = set()
        queue = [first_id]

        while queue:
            curr = queue.pop(0)
            if curr in visited or curr not in blocks:
                continue
            visited.add(curr)
            for succ in blocks[curr].successor_ids:
                if succ not in visited:
                    queue.append(succ)

        return visited
