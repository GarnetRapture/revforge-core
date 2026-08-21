"""SDK interface for native function decompilation."""

from __future__ import annotations

from typing import Dict, Optional, Union

from revforge_core.decompiler.engine import DecompilerEngine
from revforge_core.ir.models import FunctionIR
from revforge_core.sdk.functions import FunctionDescriptor, get_function
from revforge_core.sdk.session import AnalysisSession


def decompile(target: Union[int, FunctionDescriptor, FunctionIR]) -> str:
    """Decompile a function at EA, FunctionDescriptor, or FunctionIR into C pseudocode."""
    session = AnalysisSession.get()
    if session.run is None:
        return "// Error: No active analysis database loaded in session."

    func_ir: Optional[FunctionIR] = None

    if isinstance(target, int):
        # Lookup by entry VA
        for f in session.run.functions.values():
            if f.entry_va == target or (f.entry_va <= target < (f.entry_va + f.size_bytes)):
                func_ir = f
                break
    elif isinstance(target, FunctionDescriptor):
        for f in session.run.functions.values():
            if f.entry_va == target.start_ea:
                func_ir = f
                break
    elif isinstance(target, FunctionIR):
        func_ir = target

    if not func_ir:
        return f"// Error: Function not found for target {target}"

    decompiler = DecompilerEngine()
    return decompiler.decompile(
        func=func_ir,
        blocks=session.run.basic_blocks,
        instructions=session.run.instructions,
    )
