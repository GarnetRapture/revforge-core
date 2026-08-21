"""Tests for cross-reference extraction and typed reference resolution."""

from revforge_core.binary.architecture import ArchitectureKey, resolve_architecture
from revforge_core.binary.types import ArchitectureFamily, Endianness
from revforge_core.binary.xrefs import XrefEngine
from revforge_core.ir.models import BranchType, InstructionIR, StringEntityIR
from revforge_core.ir.references import ReferenceType



def test_call_and_string_xref_extraction():
    arch = resolve_architecture(
        key=ArchitectureKey(ArchitectureFamily.X86, 64, Endianness.LITTLE),
        machine="x86-64",
        source="test",
        format_name="pe",
    )
    engine = XrefEngine(arch, "artifact:test:1")


    # Mock call instruction to 0x402000
    call_insn = InstructionIR(
        id="instruction:artifact:test:1:0x401000",
        artifact_id="artifact:test:1",
        va=0x401000,
        rva=0x1000,
        size=5,
        bytes_hex="e8fb0f0000",
        mnemonic="call",
        op_str="0x402000",
        target_va=0x402000,
        branch_type=BranchType.CALL,
        is_call=True,
    )


    # Mock string at 0x403000
    s_entity = StringEntityIR(
        id="string:artifact:test:1:0x403000",
        artifact_id="artifact:test:1",
        va=0x403000,
        rva=0x3000,
        length=11,
        encoding="utf-8",
        text="Hello World",
    )

    # Mock lea instruction loading string address
    lea_insn = InstructionIR(
        id="instruction:artifact:test:1:0x401005",
        artifact_id="artifact:test:1",
        va=0x401005,
        rva=0x1005,
        size=7,
        bytes_hex="488d05f41f0000",
        mnemonic="lea",
        op_str="rax, [rip + 0x1ff4]",
        target_va=0x403000,
    )

    refs = engine.extract_xrefs(
        instructions=[call_insn, lea_insn],
        functions={},
        strings=[s_entity],
        imports=[],
        exports=[],
    )


    assert len(refs) >= 2

    # Verify call reference
    call_refs = [r for r in refs.values() if r.ref_type == ReferenceType.CALL]
    assert len(call_refs) == 1
    assert call_refs[0].from_va == 0x401000
    assert call_refs[0].to_va == 0x402000

    # Verify data/address_of reference to string
    str_refs = [r for r in refs.values() if r.ref_type == ReferenceType.STRING_REF]
    assert len(str_refs) == 1
    assert str_refs[0].to_va == 0x403000
