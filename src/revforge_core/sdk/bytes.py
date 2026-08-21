"""RevForge Core SDK Virtual Memory Byte Access Routines."""

from __future__ import annotations

import struct
from typing import Optional

from revforge_core.sdk.session import AnalysisSession


def get_bytes(ea: int, size: int) -> Optional[bytes]:
    """Read a raw slice of bytes from virtual address."""
    session = AnalysisSession.get()
    if not session.loader:
        return None
    try:
        return session.loader.read_memory(ea, size)
    except Exception:
        return None


def get_byte(ea: int) -> int:
    """Read an 8-bit unsigned integer from address."""
    data = get_bytes(ea, 1)
    return data[0] if data else 0xFF


def get_word(ea: int, little_endian: bool = True) -> int:
    """Read a 16-bit unsigned integer from address."""
    data = get_bytes(ea, 2)
    if not data or len(data) != 2:
        return 0xFFFF
    fmt = "<H" if little_endian else ">H"
    return struct.unpack(fmt, data)[0]


def get_dword(ea: int, little_endian: bool = True) -> int:
    """Read a 32-bit unsigned integer from address."""
    data = get_bytes(ea, 4)
    if not data or len(data) != 4:
        return 0xFFFFFFFF
    fmt = "<I" if little_endian else ">I"
    return struct.unpack(fmt, data)[0]


def get_qword(ea: int, little_endian: bool = True) -> int:
    """Read a 64-bit unsigned integer from address."""
    data = get_bytes(ea, 8)
    if not data or len(data) != 8:
        return 0xFFFFFFFFFFFFFFFF
    fmt = "<Q" if little_endian else ">Q"
    return struct.unpack(fmt, data)[0]


def get_item_size(ea: int) -> int:
    """Return the length in bytes of the instruction starting at address."""
    session = AnalysisSession.get()
    if session.run:
        for insn in session.run.instructions.values():
            if insn.va == ea:
                return insn.size
    return 1


def get_item_head(ea: int) -> int:
    """Find the start address of the instruction or data entity encompassing ea."""
    session = AnalysisSession.get()
    if session.run:
        for insn in session.run.instructions.values():
            if insn.va <= ea < (insn.va + insn.size):
                return insn.va
    return ea


def get_item_end(ea: int) -> int:
    """Return the upper boundary address of the entity at ea."""
    return ea + get_item_size(ea)
