"""Control Flow Flattening (CFF) recovery and dispatcher bypass engine."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, List, Optional, Tuple

from revforge_core.ir.models import BasicBlockIR, BranchType, FunctionIR, InstructionIR


@dataclass
class DeflatResult:
    is_flattened: bool
    dispatcher_block_id: Optional[str]
    recovered_edges: List[Tuple[str, str]]
    blocks: Dict[str, BasicBlockIR]


class ControlFlowDeflattener:
    """Analyzes and removes dispatcher loops introduced by control-flow flattening obfuscators."""

    def __init__(self, function: FunctionIR, blocks: Dict[str, BasicBlockIR], instructions: Dict[str, InstructionIR]):
        self.function = function
        self.blocks = {b_id: blocks[b_id] for b_id in function.basic_block_ids if b_id in blocks}
        self.instructions = instructions

    def deflatten(self) -> DeflatResult:
        """Identify dispatcher backbone, resolve state-variable transitions, and relink direct CFG edges."""
        if len(self.blocks) < 3:
            return DeflatResult(is_flattened=False, dispatcher_block_id=None, recovered_edges=[], blocks=self.blocks)

        # 1. Detect Central Dispatcher (block with high in-degree and multiple condition branches)
        dispatcher_id = self._find_dispatcher()
        if not dispatcher_id:
            return DeflatResult(is_flattened=False, dispatcher_block_id=None, recovered_edges=[], blocks=self.blocks)

        # 2. Extract State Variable Transitions from each relevant basic block
        state_to_block_map = self._build_state_to_block_map(dispatcher_id)
        if not state_to_block_map:
            return DeflatResult(is_flattened=False, dispatcher_block_id=None, recovered_edges=[], blocks=self.blocks)

        # 3. Relink each basic block to its true target based on outgoing state assignment
        recovered_edges: List[Tuple[str, str]] = []
        new_blocks: Dict[str, BasicBlockIR] = {}

        for b_id, block in self.blocks.items():
            if b_id == dispatcher_id:
                continue

            next_state = self._extract_outgoing_state(block)
            if next_state is not None and next_state in state_to_block_map:
                target_block_id = state_to_block_map[next_state]
                if target_block_id != b_id:
                    recovered_edges.append((b_id, target_block_id))
                    
                    # Update block with direct successor
                    updated_block = BasicBlockIR(
                        id=block.id,
                        artifact_id=block.artifact_id,
                        function_id=block.function_id,
                        start_va=block.start_va,
                        end_va=block.end_va,
                        start_rva=block.start_rva,
                        end_rva=block.end_rva,
                        instruction_ids=block.instruction_ids,
                        predecessor_ids=block.predecessor_ids,
                        successor_ids=[target_block_id],
                        terminator_type=BranchType.UNCONDITIONAL_JUMP,
                    )
                    new_blocks[b_id] = updated_block
                    continue

            new_blocks[b_id] = block

        return DeflatResult(
            is_flattened=True,
            dispatcher_block_id=dispatcher_id,
            recovered_edges=recovered_edges,
            blocks=new_blocks,
        )

    def _find_dispatcher(self) -> Optional[str]:
        """Find the loop dispatcher block that most blocks jump back to."""
        in_degrees: Dict[str, int] = {b_id: 0 for b_id in self.blocks}
        for block in self.blocks.values():
            for succ in block.successor_ids:
                if succ in in_degrees:
                    in_degrees[succ] += 1

        # The dispatcher typically has branching successors (>= 2) and highest in-degree (>= 1)
        candidates = [
            (b_id, deg) for b_id, deg in in_degrees.items()
            if len(self.blocks[b_id].successor_ids) >= 2 and deg >= 1
        ]
        if candidates:
            candidates.sort(key=lambda x: x[1], reverse=True)
            return candidates[0][0]
        return None


    def _build_state_to_block_map(self, dispatcher_id: str) -> Dict[int, str]:
        """Map state constant values to target handler blocks."""
        mapping: Dict[int, str] = {}
        disp_block = self.blocks.get(dispatcher_id)
        if not disp_block:
            return mapping

        # 1. Trace dispatcher's own cmp instructions
        for insn_id in disp_block.instruction_ids:
            insn = self.instructions.get(insn_id)
            if insn and insn.mnemonic.lower() == "cmp":
                m = re.search(r"(?:0x[0-9a-fA-F]+|\d+)", insn.op_str)
                if m and disp_block.successor_ids:
                    val = int(m.group(0), 0)
                    # The matched branch is the second successor if multiple, else first
                    target_id = disp_block.successor_ids[1] if len(disp_block.successor_ids) > 1 else disp_block.successor_ids[0]
                    mapping[val] = target_id

        # 2. Trace successor blocks of dispatcher for cmp <state>, <constant>
        for succ_id in disp_block.successor_ids:
            succ_block = self.blocks.get(succ_id)
            if not succ_block:
                continue

            for insn_id in succ_block.instruction_ids:
                insn = self.instructions.get(insn_id)
                if not insn:
                    continue

                if insn.mnemonic.lower() == "cmp":
                    # e.g., cmp eax, 0x1234
                    m = re.search(r"(?:0x[0-9a-fA-F]+|\d+)", insn.op_str)
                    if m:
                        val = int(m.group(0), 0)
                        mapping[val] = succ_id


        # Also fallback: if block itself starts with state check
        for b_id, block in self.blocks.items():
            if b_id == dispatcher_id:
                continue
            for insn_id in block.instruction_ids[:3]:
                insn = self.instructions.get(insn_id)
                if insn and insn.mnemonic.lower() == "cmp":
                    m = re.search(r"(?:0x[0-9a-fA-F]+|\d+)", insn.op_str)
                    if m:
                        val = int(m.group(0), 0)
                        mapping[val] = b_id

        return mapping

    def _extract_outgoing_state(self, block: BasicBlockIR) -> Optional[int]:
        """Find the state constant assigned at the end of a basic block."""
        for insn_id in reversed(block.instruction_ids):
            insn = self.instructions.get(insn_id)
            if not insn:
                continue

            if insn.mnemonic.lower() == "mov":
                # e.g. mov dword ptr [rbp-4], 0x1234 or mov eax, 0x1234
                tokens = [t.strip() for t in insn.op_str.split(",")]
                if len(tokens) == 2:
                    val_str = tokens[1]
                    if val_str.startswith("0x") or val_str.isdigit():
                        return int(val_str, 0)
        return None
