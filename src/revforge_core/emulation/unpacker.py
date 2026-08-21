"""Dynamic unpacking and Original Entry Point (OEP) discovery engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from revforge_core.emulation.cpu import VirtualCPU
from revforge_core.emulation.emulator import MiniEmulator


@dataclass(frozen=True)
class UnpackResult:
    oep_va: int
    initial_ep_va: int
    instructions_executed: int
    unpacked_memory_dump: bytes
    dump_base_va: int
    dump_size: int
    modified_byte_count: int


class DynamicUnpacker:
    """Emulates decryption stubs and dynamically tracks control flow transfers to unpacked payloads."""

    def __init__(self, bits: int = 64):
        self.bits = bits
        self.cpu = VirtualCPU(bits=bits)
        self.emulator = MiniEmulator(self.cpu, bits=bits)

    def unpack_buffer(
        self,
        raw_image: bytes,
        base_va: int,
        entry_point_va: int,
        max_steps: int = 50000,
    ) -> UnpackResult:
        """Emulate binary execution starting at entry_point_va until payload is decrypted and OEP is reached."""
        # 1. Map initial image
        self.cpu.map_memory(base_va, raw_image)

        # 2. Setup Stack
        stack_base = 0x7FFFFFFF0000 if self.bits == 64 else 0x00190000
        self.cpu.sp = stack_base
        self.cpu.ip = entry_point_va

        # Initial bounds of packed code
        stub_start = entry_point_va
        stub_end = entry_point_va + 0x1000

        steps = 0
        oep_va = entry_point_va
        reached_oep = False

        while steps < max_steps:
            curr_ip = self.cpu.ip

            # Check if executing in a self-modified / freshly decrypted byte area
            if curr_ip in self.cpu.written_vas and curr_ip != stub_start:
                oep_va = curr_ip
                reached_oep = True
                break

            # Check for long tail jump outside the unpacking stub boundary
            if curr_ip < stub_start or curr_ip > (stub_end + len(raw_image)):
                oep_va = curr_ip
                reached_oep = True
                break

            if not self.emulator.step():
                break

            steps += 1

        # Extract memory dump of modified payload region
        dump_bytes = self.cpu.read_bytes(base_va, len(raw_image))

        return UnpackResult(
            oep_va=oep_va if reached_oep else entry_point_va,
            initial_ep_va=entry_point_va,
            instructions_executed=steps,
            unpacked_memory_dump=dump_bytes,
            dump_base_va=base_va,
            dump_size=len(dump_bytes),
            modified_byte_count=len(self.cpu.written_vas),
        )
