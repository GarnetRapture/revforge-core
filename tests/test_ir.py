from revforge_core.binary.architecture import ArchitectureKey, resolve_architecture
from revforge_core.binary.types import ArchitectureFamily, BinaryFormat, Endianness
from revforge_core.ir.identifiers import make_artifact_id, make_function_id, make_instruction_id
from revforge_core.ir.models import AnalysisRun, ArtifactIR, BasicBlockIR, FunctionIR, InstructionIR
from revforge_core.ir.schema import get_ir_schema
from revforge_core.ir.serialization import dump_run_json, load_run_json


def test_deterministic_identifiers():
    art_id = make_artifact_id("a" * 64)
    assert art_id.startswith("artifact:")

    fn_id = make_function_id(art_id, 0x401000)
    assert fn_id == f"function:{art_id}:0x401000"

    insn_id = make_instruction_id(art_id, 0x401005)
    assert insn_id == f"instruction:{art_id}:0x401005"


def test_ir_schema_generation():
    schema = get_ir_schema()
    assert isinstance(schema, dict)
    assert "AnalysisRun" in schema
    assert "Function" in schema



def test_ir_serialization_roundtrip():
    art = ArtifactIR(
        id="artifact:test:123",
        path="sample.exe",
        size=1024,
        sha256="b" * 64,
        md5="c" * 32,
    )
    arch = resolve_architecture(
        key=ArchitectureKey(ArchitectureFamily.X86, 64, Endianness.LITTLE),
        machine="x86-64",
        source="test",
        format_name="pe",
    )


    insn = InstructionIR(
        id="instruction:artifact:test:123:0x1000",
        artifact_id="artifact:test:123",
        va=0x1000,
        rva=0x1000,
        size=3,
        bytes_hex="4889e5",
        mnemonic="mov",
        op_str="rbp, rsp",
    )

    block = BasicBlockIR(
        id="block:artifact:test:123:0x1000",
        artifact_id="artifact:test:123",
        function_id="function:artifact:test:123:0x1000",
        start_va=0x1000,
        end_va=0x1003,
        start_rva=0x1000,
        end_rva=0x1003,
        instruction_ids=[insn.id],
    )


    func = FunctionIR(
        id="function:artifact:test:123:0x1000",
        artifact_id="artifact:test:123",
        name="main",
        entry_va=0x1000,
        entry_rva=0x1000,
        size_bytes=3,
        basic_block_ids=[block.id],
    )


    run = AnalysisRun(
        artifact=art,
        format=BinaryFormat.PE,
        architecture=arch,
        entry_point=0x1000,
        image_base=0x140000000,
        functions={func.id: func},
        basic_blocks={block.id: block},
        instructions={insn.id: insn},
    )

    json_str = dump_run_json(run)
    assert "artifact:test:123" in json_str

    restored = load_run_json(json_str)
    assert restored.artifact.id == run.artifact.id
    assert len(restored.functions) == 1
    assert restored.functions[func.id].name == "main"
