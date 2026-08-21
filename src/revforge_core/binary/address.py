"""Address space definitions, mappings, and conversions.

Defines canonical representations for addresses across file offset, RVA,
virtual address (VA), and section-relative spaces, ensuring bidirectional
conversions and boundary validation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional, Sequence
from pydantic import BaseModel, ConfigDict, Field

from revforge_core.core.errors import InvalidAddressError

if TYPE_CHECKING:
    from revforge_core.binary.section import Section



class AddressRef(BaseModel):
    """Normalized address record tying an address back to all its coordinate frames."""

    model_config = ConfigDict(frozen=True)

    va: int = Field(ge=0, description="Virtual Address in process memory space.")
    rva: int = Field(ge=0, description="Relative Virtual Address from image base.")
    file_offset: Optional[int] = Field(default=None, ge=0, description="Offset in disk image.")
    section_name: Optional[str] = Field(default=None, description="Enclosing section name.")
    section_offset: Optional[int] = Field(default=None, ge=0, description="Offset within section.")

    def __str__(self) -> str:
        return f"VA:0x{self.va:X} (RVA:0x{self.rva:X})"


@dataclass(frozen=True, slots=True)
class MemoryRange:
    """A contiguous virtual memory span."""

    start: int
    size: int

    @property
    def end(self) -> int:
        return self.start + self.size

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def contains_range(self, address: int, size: int) -> bool:
        return self.start <= address and (address + size) <= self.end


class AddressSpace:
    """Manages virtual memory layouts and performs safe coordinate translation."""

    def __init__(self, image_base: int, sections: Sequence["Section"]):
        self.image_base = image_base
        self.sections = list(sections)

    def find_section_by_va(self, va: int) -> Optional["Section"]:
        """Find the section containing the given virtual address."""
        for sec in self.sections:
            if sec.contains_va(va):
                return sec
        return None

    def find_section_by_rva(self, rva: int) -> Optional["Section"]:
        """Find the section containing the given relative virtual address."""
        return self.find_section_by_va(self.image_base + rva)

    def find_section_by_offset(self, file_offset: int) -> Optional["Section"]:
        """Find the section containing the given file offset."""
        for sec in self.sections:
            if sec.contains_file_offset(file_offset):
                return sec
        return None

    def va_to_rva(self, va: int) -> int:
        """Convert a virtual address to relative virtual address."""
        if va < self.image_base:
            raise InvalidAddressError(f"VA 0x{va:X} is below image base 0x{self.image_base:X}")
        return va - self.image_base

    def rva_to_va(self, rva: int) -> int:
        """Convert a relative virtual address to virtual address."""
        return self.image_base + rva

    def va_to_offset(self, va: int) -> int:
        """Convert a virtual address to an absolute file offset."""
        sec = self.find_section_by_va(va)
        if sec is None or sec.file_offset is None:
            raise InvalidAddressError(f"VA 0x{va:X} is not mapped to any file section")
        delta = va - sec.va
        if delta >= sec.raw_size:
            raise InvalidAddressError(f"VA 0x{va:X} falls in uninitialized/BSS portion of section {sec.name}")
        return sec.file_offset + delta

    def offset_to_va(self, file_offset: int) -> int:
        """Convert a file offset to a virtual address."""
        sec = self.find_section_by_offset(file_offset)
        if sec is None or sec.file_offset is None:
            raise InvalidAddressError(f"File offset 0x{file_offset:X} is not in any mapped section")
        delta = file_offset - sec.file_offset
        return sec.va + delta

    def make_address_ref(self, va: int) -> AddressRef:
        """Build an AddressRef capturing full context for a VA."""
        rva = self.va_to_rva(va)
        sec = self.find_section_by_va(va)
        file_offset = None
        section_name = None
        section_offset = None

        if sec is not None:
            section_name = sec.name
            section_offset = va - sec.va
            if sec.file_offset is not None and section_offset < sec.raw_size:
                file_offset = sec.file_offset + section_offset

        return AddressRef(
            va=va,
            rva=rva,
            file_offset=file_offset,
            section_name=section_name,
            section_offset=section_offset,
        )

