"""RevForge Core SDK Function Analysis Routines."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntFlag
from typing import List, Optional

from revforge_core.sdk.session import BADADDR, AnalysisSession


class FunctionFlags(IntFlag):
    """Characteristics and attribute flags for recovered functions."""

    NONE = 0
    NO_RETURN = 0x00000001
    FAR = 0x00000002
    LIBRARY = 0x00000004
    STATIC = 0x00000008
    FRAME_POINTER = 0x00000010
    USER_FAR = 0x00000020
    HIDDEN = 0x00000040
    THUNK = 0x00000080


@dataclass
class FunctionDescriptor:
    """Represents a recovered function with address boundaries and attribute flags."""

    start_ea: int = BADADDR
    end_ea: int = BADADDR
    flags: FunctionFlags = FunctionFlags.NONE
    name: str = ""
    basic_block_ids: List[str] = field(default_factory=list)

    @property
    def start_address(self) -> int:
        return self.start_ea

    @property
    def end_address(self) -> int:
        return self.end_ea

    @property
    def size(self) -> int:
        return max(0, self.end_ea - self.start_ea)

    def contains(self, ea: int) -> bool:
        return self.start_ea <= ea < self.end_ea


def get_function(ea: int) -> Optional[FunctionDescriptor]:
    """Retrieve the function containing or starting at the specified address."""
    session = AnalysisSession.get()
    if not session.run:
        return None

    for func in session.run.functions.values():
        start = func.entry_va
        end = start + func.size_bytes
        if start <= ea < end or ea == start:
            flags = FunctionFlags.NONE
            if func.is_import_thunk:
                flags |= FunctionFlags.THUNK
            if func.is_export:
                flags |= FunctionFlags.LIBRARY

            return FunctionDescriptor(
                start_ea=start,
                end_ea=end,
                flags=flags,
                name=func.name,
                basic_block_ids=func.basic_block_ids,
            )

    return None


def get_function_name(ea: int) -> str:
    """Retrieve the name of the function located at address."""
    fn = get_function(ea)
    return fn.name if fn else ""


def get_function_qty() -> int:
    """Return the total number of recovered functions in the binary."""
    session = AnalysisSession.get()
    return len(session.run.functions) if session.run else 0


def get_function_by_index(index: int) -> Optional[FunctionDescriptor]:
    """Retrieve the function at the specified ordinal index (sorted by start address)."""
    session = AnalysisSession.get()
    if not session.run or index < 0:
        return None

    funcs = sorted(session.run.functions.values(), key=lambda f: f.entry_va)
    if index >= len(funcs):
        return None

    return get_function(funcs[index].entry_va)
