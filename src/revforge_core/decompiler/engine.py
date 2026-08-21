"""Main orchestrator for the native C decompiler engine."""

from __future__ import annotations

from typing import Dict, Optional

from revforge_core.decompiler.c_emitter import CPseudocodeEmitter
from revforge_core.decompiler.microcode import MicroFunction
from revforge_core.decompiler.optimizer import SSAOptimizer
from revforge_core.decompiler.ssa import SSAEngine
from revforge_core.decompiler.structurer import ControlFlowStructurer
from revforge_core.decompiler.translator import MicrocodeTranslator
from revforge_core.ir.models import BasicBlockIR, FunctionIR, InstructionIR


class DecompilerEngine:
    """End-to-end decompiler pipeline translating disassembly into optimized C pseudocode."""

    def __init__(self, optimize_ssa: bool = True):
        self.optimize_ssa = optimize_ssa

    def decompile(
        self,
        func: FunctionIR,
        blocks: Dict[str, BasicBlockIR],
        instructions: Dict[str, InstructionIR],
    ) -> str:
        """Execute full decompiler pipeline on a function and return C pseudocode."""
        # 1. Translate Disassembly to Microcode IR
        m_func = MicrocodeTranslator.translate_function(func, blocks, instructions)

        # 2. SSA Form Conversion
        ssa_engine = SSAEngine(m_func)
        m_func = ssa_engine.transform()

        # 3. SSA Optimization Passes
        if self.optimize_ssa:
            optimizer = SSAOptimizer(m_func)
            m_func = optimizer.optimize()

        # 4. AST Control Flow Structuring
        structurer = ControlFlowStructurer(m_func)
        ast_root = structurer.structure()

        # 5. Emit C Pseudocode
        emitter = CPseudocodeEmitter(m_func, ast_root)
        return emitter.emit()
