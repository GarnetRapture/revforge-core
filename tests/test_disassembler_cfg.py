"""Tests for multi-architecture disassembly and CFG basic block recovery."""

from pathlib import Path

from revforge_core.binary.architecture import ArchitectureKey, resolve_architecture
from revforge_core.binary.cfg import CFGBuilder
from revforge_core.binary.disassembler import MultiArchDisassembler
from revforge_core.binary.loader import BinaryLoader
from revforge_core.binary.types import ArchitectureFamily, Endianness

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_disassembler_and_cfg_x86_64():
    target = FIXTURES_DIR / "elf_x86_64/sample"
    loader = BinaryLoader(target)

    arch_info = resolve_architecture(
        key=ArchitectureKey(ArchitectureFamily.X86, 64, Endianness.LITTLE),
        machine="x86_64",
        source="elf",
        format_name="elf",
    )

    disasm = MultiArchDisassembler(arch_info)
    exec_secs = [s for s in loader.sections.values() if s.is_executable]
    assert len(exec_secs) > 0

    sec = exec_secs[0]
    code = loader.read_memory(sec.va, min(128, sec.virtual_size))
    insns = disasm.disassemble(code, sec.va, sec.va - loader.image_base, "artifact:test:1")

    assert len(insns) > 0
    # Every instruction must have valid mnemonic and positive size
    for insn in insns:
        assert len(insn.mnemonic) > 0
        assert insn.size > 0

    # Build CFG
    cfg_builder = CFGBuilder()
    blocks = cfg_builder.build_blocks(insns, "function:test:0x1000", "artifact:test:1")
    assert len(blocks) > 0


def test_disassembler_arm64():
    target = FIXTURES_DIR / "elf_arm64/sample"
    loader = BinaryLoader(target)

    arch_info = resolve_architecture(
        key=ArchitectureKey(ArchitectureFamily.ARM, 64, Endianness.LITTLE),
        machine="aarch64",
        source="elf",
        format_name="elf",
    )

    disasm = MultiArchDisassembler(arch_info)
    exec_secs = [s for s in loader.sections.values() if s.is_executable]
    assert len(exec_secs) > 0


    sec = exec_secs[0]
    code = loader.read_memory(sec.va, min(128, sec.virtual_size))
    insns = disasm.disassemble(code, sec.va, sec.va - loader.image_base, "artifact:test:arm")
    assert len(insns) > 0
