"""Virtual CPU register state, flags, and memory management."""

from __future__ import annotations

import struct
from typing import Dict, Optional, Set


class VirtualCPU:
    """Simulates 64-bit/32-bit x86/ARM CPU registers and linear virtual memory space."""

    REG_64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"]
    REG_32_MAP = {
        "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
        "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
        "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
        "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
        "eip": "rip",
    }
    REG_16_MAP = {
        "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx",
        "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp",
    }
    REG_8_LOW_MAP = {
        "al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx",
        "sil": "rsi", "dil": "rdi", "bpl": "rbp", "spl": "rsp",
    }
    REG_8_HIGH_MAP = {
        "ah": "rax", "bh": "rbx", "ch": "rcx", "dh": "rdx",
    }

    def __init__(self, bits: int = 64):
        self.bits = bits
        self.mask = 0xFFFFFFFFFFFFFFFF if bits == 64 else 0xFFFFFFFF
        self.regs: Dict[str, int] = {r: 0 for r in self.REG_64}
        
        # Flags
        self.zf: bool = False
        self.cf: bool = False
        self.sf: bool = False
        self.of: bool = False

        # Memory Pages: page_addr -> bytearray(4096)
        self.memory_pages: Dict[int, bytearray] = {}
        # Track written bytes for self-modifying / unpacking detection
        self.written_vas: Set[int] = set()

    def get_reg(self, name: str) -> int:
        """Get register value supporting 64/32/16/8-bit register names."""
        clean = name.lower().strip()
        if clean in self.regs:
            return self.regs[clean] & self.mask
        if clean in self.REG_32_MAP:
            return self.regs[self.REG_32_MAP[clean]] & 0xFFFFFFFF
        if clean in self.REG_16_MAP:
            return self.regs[self.REG_16_MAP[clean]] & 0xFFFF
        if clean in self.REG_8_LOW_MAP:
            return self.regs[self.REG_8_LOW_MAP[clean]] & 0xFF
        if clean in self.REG_8_HIGH_MAP:
            return (self.regs[self.REG_8_HIGH_MAP[clean]] >> 8) & 0xFF
        return 0

    def set_reg(self, name: str, val: int) -> None:
        """Set register value with proper bit masking and 32-bit zero-extension rules."""
        clean = name.lower().strip()
        val = val & 0xFFFFFFFFFFFFFFFF
        if clean in self.regs:
            self.regs[clean] = val & self.mask
        elif clean in self.REG_32_MAP:
            target = self.REG_32_MAP[clean]
            # In x86_64, writing to a 32-bit subregister zero-extends to 64-bit
            self.regs[target] = val & 0xFFFFFFFF
        elif clean in self.REG_16_MAP:
            target = self.REG_16_MAP[clean]
            old = self.regs[target] & ~0xFFFF
            self.regs[target] = (old | (val & 0xFFFF)) & self.mask
        elif clean in self.REG_8_LOW_MAP:
            target = self.REG_8_LOW_MAP[clean]
            old = self.regs[target] & ~0xFF
            self.regs[target] = (old | (val & 0xFF)) & self.mask
        elif clean in self.REG_8_HIGH_MAP:
            target = self.REG_8_HIGH_MAP[clean]
            old = self.regs[target] & ~0xFF00
            self.regs[target] = (old | ((val & 0xFF) << 8)) & self.mask

    @property
    def ip(self) -> int:
        return self.regs["rip"] & self.mask

    @ip.setter
    def ip(self, val: int) -> None:
        self.regs["rip"] = val & self.mask

    @property
    def sp(self) -> int:
        return self.regs["rsp"] & self.mask

    @sp.setter
    def sp(self, val: int) -> None:
        self.regs["rsp"] = val & self.mask

    def map_memory(self, va: int, data: bytes) -> None:
        """Map raw bytes into virtual memory pages."""
        for i, b in enumerate(data):
            addr = va + i
            page_addr = addr & ~0xFFF
            offset = addr & 0xFFF
            if page_addr not in self.memory_pages:
                self.memory_pages[page_addr] = bytearray(4096)
            self.memory_pages[page_addr][offset] = b

    def read_bytes(self, va: int, size: int) -> bytes:
        """Read a continuous byte sequence from virtual memory."""
        out = bytearray(size)
        for i in range(size):
            addr = va + i
            page_addr = addr & ~0xFFF
            offset = addr & 0xFFF
            if page_addr in self.memory_pages:
                out[i] = self.memory_pages[page_addr][offset]
            else:
                out[i] = 0
        return bytes(out)

    def write_bytes(self, va: int, data: bytes) -> None:
        """Write bytes to virtual memory and flag written addresses."""
        for i, b in enumerate(data):
            addr = va + i
            page_addr = addr & ~0xFFF
            offset = addr & 0xFFF
            if page_addr not in self.memory_pages:
                self.memory_pages[page_addr] = bytearray(4096)
            self.memory_pages[page_addr][offset] = b
            self.written_vas.add(addr)

    def read_int(self, va: int, size: int) -> int:
        """Read 1, 2, 4, or 8 byte integer in little-endian."""
        b = self.read_bytes(va, size)
        if size == 1:
            return b[0] if b else 0
        elif size == 2:
            return struct.unpack("<H", b)[0]
        elif size == 4:
            return struct.unpack("<I", b)[0]
        elif size == 8:
            return struct.unpack("<Q", b)[0]
        return 0

    def write_int(self, va: int, val: int, size: int) -> None:
        """Write integer to memory in little-endian format."""
        if size == 1:
            self.write_bytes(va, bytes([val & 0xFF]))
        elif size == 2:
            self.write_bytes(va, struct.pack("<H", val & 0xFFFF))
        elif size == 4:
            self.write_bytes(va, struct.pack("<I", val & 0xFFFFFFFF))
        elif size == 8:
            self.write_bytes(va, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

    def push(self, val: int) -> None:
        """Push value onto stack."""
        step = 8 if self.bits == 64 else 4
        self.sp -= step
        self.write_int(self.sp, val, step)

    def pop(self) -> int:
        """Pop value from stack."""
        step = 8 if self.bits == 64 else 4
        val = self.read_int(self.sp, step)
        self.sp += step
        return val

    def set_flags_arithmetic(self, res: int, op1: int, op2: int, size: int = 8) -> None:
        """Update Zero, Sign, and Carry flags for arithmetic operations."""
        mask = (1 << (size * 8)) - 1
        sign_bit = 1 << (size * 8 - 1)
        res_masked = res & mask
        
        self.zf = (res_masked == 0)
        self.sf = bool(res_masked & sign_bit)
        self.cf = res > mask or res < 0
