"""Virtual CPU emulation and dynamic unpacking engine."""

from revforge_core.emulation.cpu import VirtualCPU
from revforge_core.emulation.emulator import MiniEmulator
from revforge_core.emulation.unpacker import DynamicUnpacker, UnpackResult

__all__ = [
    "DynamicUnpacker",
    "MiniEmulator",
    "UnpackResult",
    "VirtualCPU",
]
