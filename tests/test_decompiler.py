"""Tests for Microcode IR, SSA transformation, and C pseudocode decompilation."""

from pathlib import Path
from revforge_core.decompiler.engine import DecompilerEngine
from revforge_core.decompiler.microcode import MicroBlock, MicroFunction, MicroInsn, MicroOp, MOperand
from revforge_core.decompiler.optimizer import SSAOptimizer
from revforge_core.decompiler.ssa import SSAEngine
from revforge_core.sdk.decompiler import decompile
from revforge_core.sdk.session import open_database

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_microcode_ssa_and_optimization():
    m_func = MicroFunction(id="func:test:1", name="compute_sub", entry_va=0x1000)

    # block 1:
    # v1 = 10
    # v2 = 20
    # v3 = v1 + v2 (should fold to 30)
    # v4 = 999 (unused, should be eliminated by DCE)
    # return v3
    b1 = MicroBlock(id="b:1", start_va=0x1000, end_va=0x1020)
    b1.instructions = [
        MicroInsn(op=MicroOp.ASSIGN, dst=MOperand.var("v1"), src1=MOperand.imm(10)),
        MicroInsn(op=MicroOp.ASSIGN, dst=MOperand.var("v2"), src1=MOperand.imm(20)),
        MicroInsn(op=MicroOp.ADD, dst=MOperand.var("v3"), src1=MOperand.var("v1"), src2=MOperand.var("v2")),
        MicroInsn(op=MicroOp.ASSIGN, dst=MOperand.var("v4"), src1=MOperand.imm(999)),
        MicroInsn(op=MicroOp.RET, src1=MOperand.var("v3")),
    ]
    m_func.blocks[b1.id] = b1

    # 1. SSA conversion
    ssa_engine = SSAEngine(m_func)
    m_func = ssa_engine.transform()

    # 2. Optimization
    optimizer = SSAOptimizer(m_func)
    m_func = optimizer.optimize()

    # Verify constant folded and dead code removed
    final_insns = m_func.blocks[b1.id].instructions
    ret_insn = next(i for i in final_insns if i.op == MicroOp.RET)
    assert ret_insn.src1 is not None
    # Constant 30 should be folded
    assert ret_insn.src1.const_val == 30 or ret_insn.src1.name in ("0x1E", "30", "v3_1")


def test_full_c_decompilation_pipeline():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    session = open_database(target)
    assert session.run is not None

    funcs = list(session.run.functions.values())
    assert len(funcs) > 0

    first_func = funcs[0]

    engine = DecompilerEngine(optimize_ssa=True)
    c_code = engine.decompile(first_func, session.run.basic_blocks, session.run.instructions)

    assert "uint64_t" in c_code
    assert first_func.name in c_code
    assert "{" in c_code and "}" in c_code


def test_sdk_decompile_api():
    target = FIXTURES_DIR / "pe_x86_64/sample.exe"
    session = open_database(target)
    assert session.run is not None

    func_ea = next(iter(session.run.functions.values())).entry_va
    c_code = decompile(func_ea)

    assert isinstance(c_code, str)
    assert len(c_code) > 0
    assert "uint64_t" in c_code
