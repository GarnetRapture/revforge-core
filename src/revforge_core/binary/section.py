"""Section and segment representations with strict permission handling.

Ensures executable sections are identified purely by memory protection flags
(read/write/execute) rather than arbitrary section names.
"""

from __future__ import annotations

import math
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy for a byte string (0.0 to 8.0)."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    frequencies = [0] * 256
    for b in data:
        frequencies[b] += 1
    for count in frequencies:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


class Section(BaseModel):
    """Normalized representation of a binary section."""

    model_config = ConfigDict(frozen=True)

    name: str = Field(description="Section name from binary headers.")
    va: int = Field(ge=0, description="Virtual address when loaded in memory.")
    rva: int = Field(ge=0, description="Relative virtual address from image base.")
    file_offset: Optional[int] = Field(default=None, ge=0, description="Offset in disk image.")
    raw_size: int = Field(default=0, ge=0, description="Size on disk in bytes.")
    virtual_size: int = Field(ge=0, description="Allocated size in virtual memory.")
    is_readable: bool = True
    is_writable: bool = False
    is_executable: bool = False
    alignment: int = Field(default=0x1000, ge=0)
    entropy: float = Field(default=0.0, ge=0.0, le=8.0)
    segment_name: Optional[str] = None
    original_flags: int = 0

    @property
    def virtual_end(self) -> int:
        """End virtual address of this section."""
        return self.va + max(self.virtual_size, self.raw_size)

    def contains_va(self, va: int) -> bool:
        """Check if a virtual address is inside this section's virtual span."""
        return self.va <= va < self.virtual_end

    def contains_file_offset(self, offset: int) -> bool:
        """Check if a file offset falls inside the initialized portion of this section."""
        if self.file_offset is None or self.raw_size == 0:
            return False
        return self.file_offset <= offset < (self.file_offset + self.raw_size)


class Segment(BaseModel):
    """Normalized representation of a binary segment / load command."""

    model_config = ConfigDict(frozen=True)

    name: str
    va: int = Field(ge=0)
    virtual_size: int = Field(ge=0)
    file_offset: int = Field(ge=0)
    file_size: int = Field(ge=0)
    is_readable: bool = True
    is_writable: bool = False
    is_executable: bool = False
    alignment: int = 0x1000
