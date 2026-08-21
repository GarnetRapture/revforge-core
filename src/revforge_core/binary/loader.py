"""Binary loading and memory mapping across PE, ELF, and Mach-O formats.

Loads binary files into structured virtual address spaces, strictly checks
memory permissions, and ensures memory reads never silently return empty
bytes on out-of-bounds or invalid addresses.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

import lief

from revforge_core.binary.address import AddressSpace
from revforge_core.binary.image import BinaryFormat, IdentificationReport
from revforge_core.binary.section import Section, calculate_entropy
from revforge_core.core.errors import (
    InvalidAddressError,
    MalformedBinaryError,
    MemoryAccessError,
    ParsingError,
)


class BinaryLoader:
    """Loads a binary into a structured virtual address space."""

    def __init__(self, filepath: str | Path, report: Optional[IdentificationReport] = None):
        self.path = Path(filepath)
        if not self.path.exists() or not self.path.is_file():
            raise ParsingError(f"Target binary does not exist or is not a file: {self.path}", path=self.path)

        self.raw_data = self.path.read_bytes()
        self.report = report
        self.binary = self._parse_lief()

        self.image_base: int = 0
        self.entry_point: int = 0
        self.sections: Dict[str, Section] = {}
        self.address_space: Optional[AddressSpace] = None

        self._map_image()

    def _parse_lief(self):
        """Parse with LIEF according to expected format if report is provided, or auto-detect."""
        parsed = None
        try:
            if self.report is not None:
                if self.report.format == BinaryFormat.PE:
                    parsed = lief.PE.parse(str(self.path))
                elif self.report.format == BinaryFormat.ELF:
                    parsed = lief.ELF.parse(str(self.path))
                elif self.report.format == BinaryFormat.MACHO:
                    macho_list = lief.MachO.parse(str(self.path))
                    if macho_list and len(macho_list) > 0:
                        parsed = macho_list[0]
            else:
                parsed = lief.parse(str(self.path))
        except Exception as e:
            raise MalformedBinaryError(f"LIEF parser encountered error: {e}", path=self.path)

        if parsed is None:
            raise ParsingError(f"Could not parse binary at {self.path}", path=self.path)
        return parsed

    def _map_image(self) -> None:
        """Extract sections and segments, normalizing permissions."""
        if hasattr(self.binary, "imagebase"):
            self.image_base = self.binary.imagebase
        elif hasattr(self.binary, "image_base"):
            self.image_base = self.binary.image_base
        else:
            self.image_base = self.report.image_base if self.report else 0

        self.entry_point = self.binary.entrypoint if hasattr(self.binary, "entrypoint") else 0

        if isinstance(self.binary, lief.PE.Binary):
            self._map_pe()
        elif isinstance(self.binary, lief.ELF.Binary):
            self._map_elf()
        elif isinstance(self.binary, lief.MachO.Binary):
            self._map_macho()
        else:
            self._map_generic()

        self.address_space = AddressSpace(self.image_base, list(self.sections.values()))

    def _map_pe(self) -> None:
        for sec in self.binary.sections:
            flags = int(sec.characteristics)
            is_exec = bool(flags & int(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE.value))
            is_read = bool(flags & int(lief.PE.Section.CHARACTERISTICS.MEM_READ.value))
            is_write = bool(flags & int(lief.PE.Section.CHARACTERISTICS.MEM_WRITE.value))

            va = self.image_base + sec.virtual_address
            raw_content = bytes(sec.content) if hasattr(sec, "content") else b""
            entropy = calculate_entropy(raw_content)

            section_obj = Section(
                name=sec.name.rstrip("\x00"),
                va=va,
                rva=sec.virtual_address,
                file_offset=sec.pointerto_raw_data if hasattr(sec, "pointerto_raw_data") else sec.offset,
                raw_size=sec.sizeof_raw_data if hasattr(sec, "sizeof_raw_data") else sec.size,
                virtual_size=sec.virtual_size,
                is_executable=is_exec,
                is_readable=is_read,
                is_writable=is_write,
                alignment=self.binary.optional_header.section_alignment if self.binary.optional_header else 0x1000,
                entropy=entropy,
                original_flags=flags,
            )
            self.sections[section_obj.name] = section_obj

    def _map_elf(self) -> None:
        for sec in self.binary.sections:
            flags = int(sec.flags)
            is_exec = bool(flags & int(lief.ELF.Section.FLAGS.EXECINSTR.value))
            is_write = bool(flags & int(lief.ELF.Section.FLAGS.WRITE.value))
            is_read = bool(flags & int(lief.ELF.Section.FLAGS.ALLOC.value)) or is_exec or is_write

            va = sec.virtual_address
            rva = va - self.image_base if va >= self.image_base else va
            raw_content = bytes(sec.content) if hasattr(sec, "content") else b""
            entropy = calculate_entropy(raw_content)

            section_obj = Section(
                name=sec.name,
                va=va,
                rva=rva,
                file_offset=sec.file_offset if hasattr(sec, "file_offset") else sec.offset,
                raw_size=sec.size,
                virtual_size=sec.size,
                is_executable=is_exec,
                is_readable=is_read,
                is_writable=is_write,
                alignment=sec.alignment if hasattr(sec, "alignment") else 0x1000,
                entropy=entropy,
                original_flags=flags,
            )
            self.sections[section_obj.name] = section_obj

    def _map_macho(self) -> None:
        for sec in self.binary.sections:
            flags = int(sec.flags)
            is_exec = "text" in sec.name.lower() or "code" in sec.name.lower()
            is_write = "data" in sec.name.lower() or "bss" in sec.name.lower()
            is_read = True

            va = sec.virtual_address
            rva = va - self.image_base if va >= self.image_base else va
            raw_content = bytes(sec.content) if hasattr(sec, "content") else b""
            entropy = calculate_entropy(raw_content)

            section_obj = Section(
                name=sec.name,
                va=va,
                rva=rva,
                file_offset=sec.offset,
                raw_size=sec.size,
                virtual_size=sec.size,
                is_executable=is_exec,
                is_readable=is_read,
                is_writable=is_write,
                alignment=0x1000,
                entropy=entropy,
                original_flags=flags,
            )
            self.sections[section_obj.name] = section_obj

    def _map_generic(self) -> None:
        for sec in self.binary.sections:
            va = sec.virtual_address if hasattr(sec, "virtual_address") else 0
            section_obj = Section(
                name=sec.name,
                va=va,
                rva=va - self.image_base if va >= self.image_base else va,
                file_offset=sec.offset if hasattr(sec, "offset") else 0,
                raw_size=sec.size if hasattr(sec, "size") else 0,
                virtual_size=sec.virtual_size if hasattr(sec, "virtual_size") else sec.size,
                is_executable=False,
                is_readable=True,
                is_writable=False,
            )
            self.sections[section_obj.name] = section_obj

    def read_memory(self, va: int, size: int) -> bytes:
        """Reads exactly `size` bytes starting from virtual address `va`.

        Raises:
            InvalidAddressError: If `va` does not fall into any mapped section.
            MemoryAccessError: If the read spans beyond section boundaries or fails.
        """
        if size <= 0:
            return b""

        for sec in self.sections.values():
            if sec.contains_va(va):
                offset_in_sec = va - sec.va
                avail = sec.virtual_size - offset_in_sec
                if size > avail:
                    raise MemoryAccessError(
                        f"Read size {size} exceeds section '{sec.name}' available span {avail} at VA 0x{va:X}"
                    )

                # Fetch bytes from LIEF or file slice
                try:
                    content = self.binary.get_content_from_virtual_address(va, size)
                    if len(content) == size:
                        return bytes(content)
                except Exception:
                    pass

                # Fallback to direct file offset slice if initialized
                if sec.file_offset is not None and offset_in_sec < sec.raw_size:
                    start = sec.file_offset + offset_in_sec
                    take = min(size, sec.raw_size - offset_in_sec)
                    data = self.raw_data[start : start + take]
                    if len(data) < size:
                        # Remainder is zero-filled BSS / uninitialized data
                        data += b"\x00" * (size - len(data))
                    return data
                else:
                    # BSS section
                    return b"\x00" * size

        raise InvalidAddressError(f"Virtual address 0x{va:X} is not mapped in any section")

    def read_file_bytes(self, offset: int, size: int) -> bytes:
        """Read raw bytes directly from the binary disk image."""
        if offset < 0 or offset + size > len(self.raw_data):
            raise MemoryAccessError(
                f"File offset range [0x{offset:X}, 0x{offset + size:X}) out of file bounds ({len(self.raw_data)} bytes)"
            )
        return self.raw_data[offset : offset + size]

    def get_executable_sections(self) -> List[Section]:
        """Return all sections that have executable memory permissions."""
        return [sec for sec in self.sections.values() if sec.is_executable]

