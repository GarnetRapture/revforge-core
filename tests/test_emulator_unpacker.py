"""Tests for Virtual CPU, MiniEmulator execution, and DynamicUnpacker OEP discovery."""

from revforge_core.emulation.cpu import VirtualCPU
from revforge_core.emulation.emulator import MiniEmulator
from revforge_core.emulation.unpacker import DynamicUnpacker


def test_virtual_cpu_registers_and_memory():
    cpu = VirtualCPU(bits=64)
    cpu.set_reg("rax", 0x1122334455667788)
    assert cpu.get_reg("rax") == 0x1122334455667788
    # Test 32-bit subregister alias
    assert cpu.get_reg("eax") == 0x55667788
    # Test 16-bit subregister alias
    assert cpu.get_reg("ax") == 0x7788
    # Test 8-bit low and high aliases
    assert cpu.get_reg("al") == 0x88
    assert cpu.get_reg("ah") == 0x77

    # Test memory mapping and integer reads/writes
    cpu.map_memory(0x401000, b"\x00" * 64)
    cpu.write_int(0x401000, 0xCAFEBABE, 4)
    assert cpu.read_int(0x401000, 4) == 0xCAFEBABE


def test_mini_emulator_arithmetic_and_branch():
    cpu = VirtualCPU(bits=64)
    # x86_64 machine code:
    # 48 c7 c0 05 00 00 00   mov rax, 5
    # 48 83 c0 0a            add rax, 10
    # 48 83 e8 03            sub rax, 3
    # c3                      ret
    code = bytes.fromhex("48c7c005000000" "4883c00a" "4883e803" "c3")

    cpu.map_memory(0x1000, code)
    cpu.ip = 0x1000
    cpu.sp = 0x7FFF0000

    emu = MiniEmulator(cpu, bits=64)
    steps = emu.run(max_instructions=10)

    assert steps >= 3
    assert cpu.get_reg("rax") == 12  # 5 + 10 - 3 = 12


def test_dynamic_unpacker_decryption_loop():
    # Simple self-modifying / unpacking stub:
    # Writes 0x90909090 to 0x1020, then jumps to 0x1020
    # mov rax, 0x1020
    # mov dword ptr [rax], 0x90909090
    # jmp rax
    stub = bytes.fromhex(
        "48b82010000000000000"   # mov rax, 0x1020
        "c70090909090"           # mov dword ptr [rax], 0x90909090
        "ffe0"                   # jmp rax
    )
    raw_buffer = stub + b"\x00" * 64

    unpacker = DynamicUnpacker(bits=64)
    res = unpacker.unpack_buffer(
        raw_image=raw_buffer,
        base_va=0x1000,
        entry_point_va=0x1000,
        max_steps=50,
    )

    assert res.oep_va == 0x1020
    assert res.instructions_executed > 0
    assert res.modified_byte_count > 0
