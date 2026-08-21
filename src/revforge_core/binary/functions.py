from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple

from revforge_core.binary.architecture import ArchitectureDescriptor, ArchitectureFamily
from revforge_core.binary.cfg import build_cfg_for_instructions
from revforge_core.core.confidence import Confidence
from revforge_core.ir.identifiers import make_function_id
from revforge_core.ir.models import BasicBlockIR, BranchType, FunctionIR, InstructionIR

if TYPE_CHECKING:
    from revforge_core.binary.disassembler import FastDisassembler
    from revforge_core.binary.loader import BinaryLoader



class FunctionRecoveryEngine:
    """Disassembles and recovers functions using hybrid recursive descent analysis."""

    def __init__(
        self,
        loader: BinaryLoader,
        arch: ArchitectureDescriptor,
        disassembler: FastDisassembler,
        artifact_id: str,
    ):
        self.loader = loader
        self.arch = arch
        self.disassembler = disassembler
        self.artifact_id = artifact_id

        self.functions: Dict[str, FunctionIR] = {}
        self.basic_blocks: Dict[str, BasicBlockIR] = {}
        self.instructions: Dict[str, InstructionIR] = {}
        self.insns_by_va: Dict[int, InstructionIR] = {}

    def recover(
        self,
        seeds: Set[int],
        symbol_names: Optional[Dict[int, str]] = None,
    ) -> Tuple[Dict[str, FunctionIR], Dict[str, BasicBlockIR], Dict[str, InstructionIR]]:
        """Recover all functions starting from explicit seeds and discovered code references."""
        symbol_names = symbol_names or {}
        discovered_function_entries: Set[int] = set(seeds)
        visited_insn_vas: Set[int] = set()

        # Step 1: Recursive Descent starting from initial seeds
        work_queue: deque[int] = deque(sorted(discovered_function_entries))
        processed_functions: Set[int] = set()

        while work_queue:
            entry_va = work_queue.popleft()
            if entry_va in processed_functions:
                continue
            processed_functions.add(entry_va)

            func_insns, new_call_targets = self._explore_function(entry_va, visited_insn_vas)
            if not func_insns:
                continue

            rva = self.loader.address_space.va_to_rva(entry_va) if self.loader.address_space else entry_va
            func_id = make_function_id(self.artifact_id, rva)
            name = symbol_names.get(entry_va, f"sub_{rva:X}")

            # Build CFG for function
            cfg = build_cfg_for_instructions(self.artifact_id, func_id, func_insns)
            for b_id, block in cfg.blocks.items():
                self.basic_blocks[b_id] = block

            # Calculate size
            min_va = min(i.va for i in func_insns)
            max_end_va = max(i.va + i.size for i in func_insns)
            size_bytes = max_end_va - min_va

            func_ir = FunctionIR(
                id=func_id,
                artifact_id=self.artifact_id,
                name=name,
                entry_va=entry_va,
                entry_rva=rva,
                size_bytes=size_bytes,
                basic_block_ids=list(cfg.blocks.keys()),
                confidence=Confidence.CONFIRMED,
            )
            self.functions[func_id] = func_ir

            for target_va in new_call_targets:
                if target_va not in processed_functions:
                    discovered_function_entries.add(target_va)
                    work_queue.append(target_va)

        # Step 2: Linear sweep over remaining gaps in executable sections
        self._linear_sweep_gaps(visited_insn_vas, symbol_names)

        # Step 3: Populate instruction mapping and link caller/callee IDs
        self._link_call_graph()

        return self.functions, self.basic_blocks, self.instructions

    def _explore_function(
        self,
        entry_va: int,
        visited_vas: Set[int],
    ) -> Tuple[List[InstructionIR], Set[int]]:
        """Explore control-flow branches for a single function."""
        func_insns: Dict[int, InstructionIR] = {}
        new_call_targets: Set[int] = set()
        branch_queue: deque[int] = deque([entry_va])
        seen_branches: Set[int] = set()

        while branch_queue:
            curr_va = branch_queue.popleft()
            if curr_va in seen_branches or curr_va in visited_vas:
                continue
            seen_branches.add(curr_va)

            # Disassemble sequentially from curr_va
            pc = curr_va
            while True:
                if pc in func_insns:
                    break
                insn_list = self.disassembler.disassemble_range(pc, 16)
                if not insn_list:
                    break

                insn = insn_list[0]
                func_insns[insn.va] = insn
                visited_vas.add(insn.va)
                self.insns_by_va[insn.va] = insn
                self.instructions[insn.id] = insn

                if insn.is_call and insn.target_va is not None:
                    new_call_targets.add(insn.target_va)

                if insn.branch_type == BranchType.UNCONDITIONAL_JUMP:
                    if insn.target_va is not None:
                        branch_queue.append(insn.target_va)
                    break
                elif insn.branch_type == BranchType.CONDITIONAL_BRANCH:
                    if insn.target_va is not None:
                        branch_queue.append(insn.target_va)
                    # Also proceed sequentially for fallthrough
                    pc = insn.va + insn.size
                elif insn.branch_type in (BranchType.RETURN, BranchType.TRAP):
                    break
                else:
                    pc = insn.va + insn.size

        return sorted(func_insns.values(), key=lambda x: x.va), new_call_targets

    def _linear_sweep_gaps(self, visited_vas: Set[int], symbol_names: Dict[int, str]) -> None:
        """Sweep unvisited executable bytes looking for function prologues."""
        for sec in self.loader.get_executable_sections():
            pc = sec.va
            end_va = sec.virtual_end

            while pc < end_va:
                if pc in visited_vas:
                    pc += 1
                    continue

                # Probe instruction at pc
                insn_list = self.disassembler.disassemble_range(pc, 16)
                if not insn_list:
                    pc += 1
                    continue

                first_insn = insn_list[0]
                if self._is_prologue(first_insn):
                    # Found candidate function
                    func_insns, _ = self._explore_function(pc, visited_vas)
                    if func_insns:
                        rva = self.loader.address_space.va_to_rva(pc) if self.loader.address_space else pc
                        func_id = make_function_id(self.artifact_id, rva)
                        name = symbol_names.get(pc, f"sub_{rva:X}")

                        cfg = build_cfg_for_instructions(self.artifact_id, func_id, func_insns)
                        for b_id, block in cfg.blocks.items():
                            self.basic_blocks[b_id] = block

                        min_va = min(i.va for i in func_insns)
                        max_end_va = max(i.va + i.size for i in func_insns)

                        func_ir = FunctionIR(
                            id=func_id,
                            artifact_id=self.artifact_id,
                            name=name,
                            entry_va=pc,
                            entry_rva=rva,
                            size_bytes=max_end_va - min_va,
                            basic_block_ids=list(cfg.blocks.keys()),
                            confidence=Confidence.CANDIDATE,
                        )
                        self.functions[func_id] = func_ir
                        pc = max_end_va
                        continue

                pc += first_insn.size

    def _is_prologue(self, insn: InstructionIR) -> bool:
        """Detect standard architectural function prologues."""
        mnemonic = insn.mnemonic.lower()
        op_str = insn.op_str.lower()

        if self.arch.family == ArchitectureFamily.X86:
            if mnemonic == "push" and op_str in ("rbp", "ebp"):
                return True
            if mnemonic == "sub" and "rsp" in op_str:
                return True
            if mnemonic == "endbr64":
                return True
        elif self.arch.family == ArchitectureFamily.ARM:
            if mnemonic in ("stp", "push") and ("x29" in op_str or "lr" in op_str or "r7" in op_str):
                return True
            if mnemonic == "sub" and "sp" in op_str:
                return True
        return False

    def _link_call_graph(self) -> None:
        """Connect caller and callee function IDs."""
        func_by_entry_va: Dict[int, FunctionIR] = {f.entry_va: f for f in self.functions.values()}

        for func in self.functions.values():
            for b_id in func.basic_block_ids:
                if b_id not in self.basic_blocks:
                    continue
                block = self.basic_blocks[b_id]
                for insn_id in block.instruction_ids:
                    if insn_id not in self.instructions:
                        continue
                    insn = self.instructions[insn_id]
                    if insn.is_call and insn.target_va is not None:
                        callee = func_by_entry_va.get(insn.target_va)
                        if callee is not None:
                            if callee.id not in func.callee_ids:
                                func.callee_ids.append(callee.id)
                            if func.id not in callee.caller_ids:
                                callee.caller_ids.append(func.id)
