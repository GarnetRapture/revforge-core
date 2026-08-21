"""RevForge Core SDK Control-Flow Graph and FlowChart Traversal."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, List, Optional

from revforge_core.sdk.functions import FunctionDescriptor
from revforge_core.sdk.session import AnalysisSession


@dataclass
class BasicBlock:
    """Represents a basic block within a function flow chart."""

    id: int
    start_ea: int
    end_ea: int
    _succ_ids: List[int] = field(default_factory=list)
    _pred_ids: List[int] = field(default_factory=list)
    _flowchart: Optional["FlowChart"] = None

    def succs(self) -> Iterator["BasicBlock"]:
        """Iterate over successor basic blocks."""
        if self._flowchart:
            for sid in self._succ_ids:
                if sid < len(self._flowchart._blocks):
                    yield self._flowchart._blocks[sid]

    def preds(self) -> Iterator["BasicBlock"]:
        """Iterate over predecessor basic blocks."""
        if self._flowchart:
            for pid in self._pred_ids:
                if pid < len(self._flowchart._blocks):
                    yield self._flowchart._blocks[pid]


class FlowChart:
    """Represents the complete control-flow graph for a function."""

    def __init__(self, func: Optional[FunctionDescriptor] = None):
        self.func = func
        self._blocks: List[BasicBlock] = []
        self._build()

    def _build(self) -> None:
        if not self.func:
            return

        session = AnalysisSession.get()
        if not session.run:
            return

        func_obj = None
        for fn in session.run.functions.values():
            if fn.entry_va == self.func.start_ea:
                func_obj = fn
                break

        if not func_obj:
            return

        raw_blocks = [session.run.basic_blocks[b] for b in func_obj.basic_block_ids if b in session.run.basic_blocks]
        raw_blocks.sort(key=lambda b: b.start_va)

        bid_to_index = {b.id: idx for idx, b in enumerate(raw_blocks)}

        for idx, rb in enumerate(raw_blocks):
            succ_indices = [bid_to_index[sid] for sid in rb.successor_ids if sid in bid_to_index]
            pred_indices = [bid_to_index[pid] for pid in rb.predecessor_ids if pid in bid_to_index]

            bb = BasicBlock(
                id=idx,
                start_ea=rb.start_va,
                end_ea=rb.end_va,
                _succ_ids=succ_indices,
                _pred_ids=pred_indices,
                _flowchart=self,
            )
            self._blocks.append(bb)

    def __iter__(self) -> Iterator[BasicBlock]:
        return iter(self._blocks)

    def __len__(self) -> int:
        return len(self._blocks)

    def __getitem__(self, idx: int) -> BasicBlock:
        return self._blocks[idx]
