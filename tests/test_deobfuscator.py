"""Tests for Control Flow Deflattener, Opaque Predicate Remover, and Instruction Simplifier."""

from revforge_core.deobfuscate.flattening import ControlFlowDeflattener
from revforge_core.deobfuscate.opaque import OpaquePredicateRemover
from revforge_core.deobfuscate.patterns import InstructionSimplifier
from revforge_core.ir.models import BasicBlockIR, BranchType, FunctionIR, InstructionIR


def test_control_flow_deflattening():
    # Construct a flattened CFG:
    # block_dispatcher (jumps to case1 or case2)
    # block_case1 (sets state=2, jumps back to dispatcher)
    # block_case2 (sets state=3, jumps back to dispatcher)
    
    insn_disp = InstructionIR(
        id="insn:disp:1", artifact_id="art:1", va=0x1000, rva=0x1000, size=5,
        mnemonic="cmp", op_str="eax, 0x2", bytes_hex="83f802", branch_type=BranchType.NONE,
    )
    insn_case1 = InstructionIR(
        id="insn:c1:1", artifact_id="art:1", va=0x1020, rva=0x1020, size=5,
        mnemonic="mov", op_str="eax, 0x2", bytes_hex="b802000000", branch_type=BranchType.NONE,
    )
    insn_case2 = InstructionIR(
        id="insn:c2:1", artifact_id="art:1", va=0x1040, rva=0x1040, size=1,
        mnemonic="ret", op_str="", bytes_hex="c3", branch_type=BranchType.RETURN, is_ret=True,
    )

    instructions = {i.id: i for i in [insn_disp, insn_case1, insn_case2]}

    b_disp = BasicBlockIR(
        id="b:disp", artifact_id="art:1", function_id="func:1", start_va=0x1000, end_va=0x1010,
        start_rva=0x1000, end_rva=0x1010, instruction_ids=[insn_disp.id],
        successor_ids=["b:case1", "b:case2"],
    )
    b_case1 = BasicBlockIR(
        id="b:case1", artifact_id="art:1", function_id="func:1", start_va=0x1020, end_va=0x1030,
        start_rva=0x1020, end_rva=0x1030, instruction_ids=[insn_case1.id],
        successor_ids=["b:disp"],
    )
    b_case2 = BasicBlockIR(
        id="b:case2", artifact_id="art:1", function_id="func:1", start_va=0x1040, end_va=0x1050,
        start_rva=0x1040, end_rva=0x1050, instruction_ids=[insn_case2.id],
        successor_ids=[],
    )

    blocks = {b.id: b for b in [b_disp, b_case1, b_case2]}
    func = FunctionIR(
        id="func:1", artifact_id="art:1", name="flattened_sub",
        entry_va=0x1000, entry_rva=0x1000, size_bytes=0x50,
        basic_block_ids=["b:disp", "b:case1", "b:case2"],
    )

    deflatter = ControlFlowDeflattener(func, blocks, instructions)
    res = deflatter.deflatten()

    assert res.is_flattened is True
    assert ("b:case1", "b:case2") in res.recovered_edges


def test_opaque_predicate_removal():
    insn_xor = InstructionIR(
        id="insn:op:1", artifact_id="art:1", va=0x1000, rva=0x1000, size=2,
        mnemonic="xor", op_str="eax, eax", bytes_hex="31c0", branch_type=BranchType.NONE,
    )
    insn_jz = InstructionIR(
        id="insn:op:2", artifact_id="art:1", va=0x1002, rva=0x1002, size=2,
        mnemonic="jz", op_str="0x1020", bytes_hex="741c", branch_type=BranchType.CONDITIONAL_BRANCH,
    )

    instructions = {insn_xor.id: insn_xor, insn_jz.id: insn_jz}

    b_entry = BasicBlockIR(
        id="b:entry", artifact_id="art:1", function_id="func:1", start_va=0x1000, end_va=0x1004,
        start_rva=0x1000, end_rva=0x1004, instruction_ids=[insn_xor.id, insn_jz.id],
        successor_ids=["b:target", "b:dead_branch"],
    )
    b_target = BasicBlockIR(
        id="b:target", artifact_id="art:1", function_id="func:1", start_va=0x1020, end_va=0x1025,
        start_rva=0x1020, end_rva=0x1025, instruction_ids=[],
        successor_ids=[],
    )
    b_dead = BasicBlockIR(
        id="b:dead_branch", artifact_id="art:1", function_id="func:1", start_va=0x1050, end_va=0x1055,
        start_rva=0x1050, end_rva=0x1055, instruction_ids=[],
        successor_ids=[],
    )

    blocks = {b.id: b for b in [b_entry, b_target, b_dead]}

    remover = OpaquePredicateRemover(blocks, instructions)
    cleaned_blocks, pruned_count = remover.simplify_predicates()

    assert pruned_count == 1
    assert "b:dead_branch" not in cleaned_blocks
    assert cleaned_blocks["b:entry"].successor_ids == ["b:target"]


def test_instruction_substitution_simplifier():
    insn_neg = InstructionIR(
        id="i:1", artifact_id="a:1", va=0x1000, rva=0x1000, size=2,
        mnemonic="neg", op_str="rbx", bytes_hex="48f7db",
    )
    insn_sub = InstructionIR(
        id="i:2", artifact_id="a:1", va=0x1002, rva=0x1002, size=3,
        mnemonic="sub", op_str="rax, rbx", bytes_hex="4829d8",
    )

    simplified = InstructionSimplifier.simplify_sequence([insn_neg, insn_sub])
    assert len(simplified) == 1
    assert simplified[0].mnemonic == "add"
    assert simplified[0].op_str == "rax, rbx"
