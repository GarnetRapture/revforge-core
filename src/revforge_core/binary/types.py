"""Common architecture and binary format type definitions."""

from revforge_core.binary.architecture import (
    ArchitectureDescriptor,
    ArchitectureFamily,
    Endianness,
    InstructionSet,
)
from revforge_core.binary.image import BinaryFormat

ArchitectureInfo = ArchitectureDescriptor

__all__ = [
    "ArchitectureDescriptor",
    "ArchitectureFamily",
    "ArchitectureInfo",
    "BinaryFormat",
    "Endianness",
    "InstructionSet",
]

