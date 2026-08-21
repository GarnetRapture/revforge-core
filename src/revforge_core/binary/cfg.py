"""Control-Flow Graph (CFG) and Basic Block construction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set

from revforge_core.ir.identifiers import make_basic_block_id
from revforge_core.ir.models import BasicBlockIR, BranchType, InstructionIR


@dataclass
class CFGEdge:
    """A directed edge between two basic blocks."""

    source_block_id: str
    target_block_id: str
    edge_type: BranchType
    target_va: int


@dataclass
class FunctionCFG:
    """The control-flow graph for a single function."""

    function_id: str
    entry_block_id: str
    blocks: Dict[str, BasicBlockIR] = field(default_factory=dict)
    edges: List[CFGEdge] = field(default_factory=list)


def build_cfg_for_instructions(
    artifact_id: str,
    function_id: str,
    instructions: List[InstructionIR],
) -> FunctionCFG:
    """Constructs basic blocks and CFG edges from a contiguous instruction list."""
    if not instructions:
        entry_id = make_basic_block_id(artifact_id, 0)
        return FunctionCFG(function_id=function_id, entry_block_id=entry_id)

    # 1. Identify block leader VAs
    leader_vas: Set[int] = {instructions[0].va}
    insn_by_va: Dict[int, InstructionIR] = {insn.va: insn for insn in instructions}
    sorted_instructions = sorted(instructions, key=lambda x: x.va)

    for i, insn in enumerate(sorted_instructions):
        if insn.branch_type in (
            BranchType.UNCONDITIONAL_JUMP,
            BranchType.CONDITIONAL_BRANCH,
            BranchType.RETURN,
            BranchType.INDIRECT_JUMP,
            BranchType.TRAP,
        ):
            # Target of branch is a leader (if it lands inside this function)
            if insn.target_va is not None and insn.target_va in insn_by_va:
                leader_vas.add(insn.target_va)
            # The next instruction following a branch is also a leader
            if i + 1 < len(sorted_instructions):
                leader_vas.add(sorted_instructions[i + 1].va)

    # 2. Partition instructions into basic blocks
    raw_blocks: List[List[InstructionIR]] = []
    current_block: List[InstructionIR] = []

    for insn in sorted_instructions:
        if insn.va in leader_vas and current_block:
            raw_blocks.append(current_block)
            current_block = []
        current_block.append(insn)

    if current_block:
        raw_blocks.append(current_block)

    # 3. Create BasicBlockIR instances
    blocks_dict: Dict[str, BasicBlockIR] = {}
    block_id_by_start_va: Dict[int, str] = {}

    for block_insns in raw_blocks:
        start_va = block_insns[0].va
        start_rva = block_insns[0].rva
        last_insn = block_insns[-1]
        end_va = last_insn.va + last_insn.size
        end_rva = last_insn.rva + last_insn.size
        b_id = make_basic_block_id(artifact_id, start_rva)
        block_id_by_start_va[start_va] = b_id

    # 4. Resolve successors and predecessors
    edges: List[CFGEdge] = []
    for block_insns in raw_blocks:
        start_va = block_insns[0].va
        start_rva = block_insns[0].rva
        last_insn = block_insns[-1]
        end_va = last_insn.va + last_insn.size
        end_rva = last_insn.rva + last_insn.size
        b_id = block_id_by_start_va[start_va]

        successors: List[str] = []
        terminator = last_insn.branch_type

        if terminator == BranchType.UNCONDITIONAL_JUMP:
            if last_insn.target_va is not None and last_insn.target_va in block_id_by_start_va:
                target_bid = block_id_by_start_va[last_insn.target_va]
                successors.append(target_bid)
                edges.append(CFGEdge(b_id, target_bid, BranchType.UNCONDITIONAL_JUMP, last_insn.target_va))
        elif terminator == BranchType.CONDITIONAL_BRANCH:
            # Branch taken edge
            if last_insn.target_va is not None and last_insn.target_va in block_id_by_start_va:
                taken_bid = block_id_by_start_va[last_insn.target_va]
                successors.append(taken_bid)
                edges.append(CFGEdge(b_id, taken_bid, BranchType.CONDITIONAL_BRANCH, last_insn.target_va))
            # Fallthrough edge
            fallthrough_va = last_insn.va + last_insn.size
            if fallthrough_va in block_id_by_start_va:
                ft_bid = block_id_by_start_va[fallthrough_va]
                successors.append(ft_bid)
                edges.append(CFGEdge(b_id, ft_bid, BranchType.NONE, fallthrough_va))
        elif terminator == BranchType.RETURN:
            # No internal successors
            pass
        else:
            # Normal sequential flow to next block if adjacent
            fallthrough_va = last_insn.va + last_insn.size
            if fallthrough_va in block_id_by_start_va:
                ft_bid = block_id_by_start_va[fallthrough_va]
                successors.append(ft_bid)
                edges.append(CFGEdge(b_id, ft_bid, BranchType.NONE, fallthrough_va))

        block_ir = BasicBlockIR(
            id=b_id,
            artifact_id=artifact_id,
            function_id=function_id,
            start_va=start_va,
            end_va=end_va,
            start_rva=start_rva,
            end_rva=end_rva,
            instruction_ids=[insn.id for insn in block_insns],
            successor_ids=successors,
            terminator_type=terminator,
        )
        blocks_dict[b_id] = block_ir

    # Backfill predecessor_ids
    for edge in edges:
        if edge.target_block_id in blocks_dict:
            target_block = blocks_dict[edge.target_block_id]
            if edge.source_block_id not in target_block.predecessor_ids:
                target_block.predecessor_ids.append(edge.source_block_id)

    entry_block_id = block_id_by_start_va[sorted_instructions[0].va]
    return FunctionCFG(
        function_id=function_id,
        entry_block_id=entry_block_id,
        blocks=blocks_dict,
        edges=edges,
    )


class CFGBuilder:
    """Builder class for constructing function control-flow graphs and basic blocks."""

    @staticmethod
    def build_blocks(
        instructions: List[InstructionIR],
        function_id: str,
        artifact_id: str,
    ) -> Dict[str, BasicBlockIR]:
        cfg = build_cfg_for_instructions(artifact_id, function_id, instructions)
        return cfg.blocks

    @staticmethod
    def build_cfg(
        instructions: List[InstructionIR],
        function_id: str,
        artifact_id: str,
    ) -> FunctionCFG:
        return build_cfg_for_instructions(artifact_id, function_id, instructions)

