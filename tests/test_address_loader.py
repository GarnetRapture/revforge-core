"""Tests for address translation, section permissions, and binary loader bounds."""

from pathlib import Path
import pytest

from revforge_core.binary.loader import BinaryLoader
from revforge_core.core.errors import InvalidAddressError, MemoryAccessError

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_pe_loader_and_address_translation():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    loader = BinaryLoader(target)

    assert loader.image_base > 0
    assert len(loader.sections) > 0
    assert loader.entry_point >= loader.image_base

    # Check reading from entry point
    ep_bytes = loader.read_memory(loader.entry_point, 4)
    assert len(ep_bytes) == 4

    # Check VA to RVA conversion
    rva = loader.address_space.va_to_rva(loader.entry_point)
    assert rva == loader.entry_point - loader.image_base

    # Check VA to File Offset
    offset = loader.address_space.va_to_offset(loader.entry_point)
    assert offset is not None
    assert offset >= 0

    # Check invalid memory access raises InvalidAddressError or MemoryAccessError
    with pytest.raises((InvalidAddressError, MemoryAccessError)):
        loader.read_memory(0xDEADBEEF0000, 16)



def test_elf_loader_and_section_permissions():
    target = FIXTURES_DIR / "elf_x86_64/sample"
    loader = BinaryLoader(target)

    exec_sections = [s for s in loader.sections.values() if s.is_executable]
    assert len(exec_sections) >= 1

    # Read bytes from first executable section
    sec = exec_sections[0]
    data = loader.read_memory(sec.va, min(16, sec.virtual_size))
    assert len(data) > 0

