"""Normalised architecture description and the backend catalogue behind it.

Format parsers translate their own machine fields into an
:class:`ArchitectureKey`; this module is the single place that decides which
disassembly backend a key maps to. Keeping that decision in one table is what
stops one format's parser from disagreeing with another's, and it means an
unsupported architecture is rejected once, here, rather than quietly falling
back to x86 somewhere downstream.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

import capstone
from pydantic import BaseModel, ConfigDict, Field

from revforge_core.core.confidence import Confidence
from revforge_core.core.errors import UnsupportedArchitectureError


class ArchitectureFamily(StrEnum):
    """The instruction set family an image targets."""

    X86 = "x86"
    ARM = "arm"


class Endianness(StrEnum):
    """Byte order of the target."""

    LITTLE = "little"
    BIG = "big"


class InstructionSet(StrEnum):
    """The concrete instruction set, once family and width are both known."""

    X86_32 = "x86-32"
    X86_64 = "x86-64"
    ARM32 = "arm"
    AARCH64 = "aarch64"


@dataclass(frozen=True, slots=True)
class ArchitectureKey:
    """What a format parser must determine before a backend can be chosen."""

    family: ArchitectureFamily
    bits: int
    endianness: Endianness


@dataclass(frozen=True, slots=True)
class _Backend:
    """A disassembly backend configuration for one architecture key."""

    instruction_set: InstructionSet
    capstone_arch: int
    capstone_base_mode: int
    supports_big_endian: bool


# The supported matrix. An architecture absent from this table has no backend and
# must be reported as unsupported rather than approximated by a neighbour.
_BACKENDS: dict[ArchitectureKey, _Backend] = {
    ArchitectureKey(ArchitectureFamily.X86, 32, Endianness.LITTLE): _Backend(
        instruction_set=InstructionSet.X86_32,
        capstone_arch=capstone.CS_ARCH_X86,
        capstone_base_mode=capstone.CS_MODE_32,
        supports_big_endian=False,
    ),
    ArchitectureKey(ArchitectureFamily.X86, 64, Endianness.LITTLE): _Backend(
        instruction_set=InstructionSet.X86_64,
        capstone_arch=capstone.CS_ARCH_X86,
        capstone_base_mode=capstone.CS_MODE_64,
        supports_big_endian=False,
    ),
    ArchitectureKey(ArchitectureFamily.ARM, 32, Endianness.LITTLE): _Backend(
        instruction_set=InstructionSet.ARM32,
        capstone_arch=capstone.CS_ARCH_ARM,
        capstone_base_mode=capstone.CS_MODE_ARM,
        supports_big_endian=True,
    ),
    ArchitectureKey(ArchitectureFamily.ARM, 32, Endianness.BIG): _Backend(
        instruction_set=InstructionSet.ARM32,
        capstone_arch=capstone.CS_ARCH_ARM,
        capstone_base_mode=capstone.CS_MODE_ARM,
        supports_big_endian=True,
    ),
    ArchitectureKey(ArchitectureFamily.ARM, 64, Endianness.LITTLE): _Backend(
        instruction_set=InstructionSet.AARCH64,
        capstone_arch=capstone.CS_ARCH_ARM64,
        capstone_base_mode=capstone.CS_MODE_ARM,
        supports_big_endian=True,
    ),
    ArchitectureKey(ArchitectureFamily.ARM, 64, Endianness.BIG): _Backend(
        instruction_set=InstructionSet.AARCH64,
        capstone_arch=capstone.CS_ARCH_ARM64,
        capstone_base_mode=capstone.CS_MODE_ARM,
        supports_big_endian=True,
    ),
}


class ArchitectureDescriptor(BaseModel):
    """A fully resolved architecture, including its disassembly backend.

    Construct through :func:`resolve_architecture` rather than directly, so that
    the Capstone settings always come from the catalogue.
    """

    model_config = ConfigDict(frozen=True)

    family: ArchitectureFamily
    bits: int = Field(description="Native pointer width in bits.")
    endianness: Endianness
    machine: str = Field(
        description="The machine identifier as spelled by the source format."
    )
    subtype: str | None = Field(
        default=None,
        description="Format-specific refinement, such as a Mach-O CPU subtype.",
    )
    instruction_set: InstructionSet
    capstone_arch: int = Field(description="capstone.CS_ARCH_* for this architecture.")
    capstone_mode: int = Field(
        description="capstone.CS_MODE_* bitmask, endianness included."
    )
    confidence: Confidence
    source: str = Field(description="Identifier of the parser that determined this.")

    @property
    def capstone_mode_names(self) -> tuple[str, ...]:
        """Names of the Capstone mode flags set, for human-readable output."""
        names: list[str] = []
        if self.capstone_mode & capstone.CS_MODE_64:
            names.append("CS_MODE_64")
        if self.capstone_mode & capstone.CS_MODE_32:
            names.append("CS_MODE_32")
        if self.capstone_mode & capstone.CS_MODE_BIG_ENDIAN:
            names.append("CS_MODE_BIG_ENDIAN")
        else:
            names.append("CS_MODE_LITTLE_ENDIAN")
        return tuple(names)


def supported_architectures() -> tuple[ArchitectureKey, ...]:
    """Return every architecture key that has a backend, for diagnostics."""
    return tuple(_BACKENDS)


def resolve_architecture(
    *,
    key: ArchitectureKey,
    machine: str,
    source: str,
    format_name: str,
    subtype: str | None = None,
    confidence: Confidence = Confidence.CONFIRMED,
) -> ArchitectureDescriptor:
    """Resolve a parser's findings into a descriptor with a real backend.

    Raises:
        UnsupportedArchitectureError: if no backend implements ``key``. This is
            deliberate: substituting a different architecture would yield
            disassembly that looks valid and is wrong.
    """
    backend = _BACKENDS.get(key)
    if backend is None:
        supported = ", ".join(
            f"{k.family}-{k.bits}-{k.endianness}" for k in sorted(
                _BACKENDS, key=lambda k: (k.family.value, k.bits, k.endianness.value)
            )
        )
        raise UnsupportedArchitectureError(
            f"no disassembly backend for {key.family}/{key.bits}-bit/{key.endianness}; "
            f"supported: {supported}",
            machine=machine,
            format_name=format_name,
        )

    mode = backend.capstone_base_mode
    if key.endianness is Endianness.BIG:
        if not backend.supports_big_endian:
            raise UnsupportedArchitectureError(
                f"{backend.instruction_set} has no big-endian backend",
                machine=machine,
                format_name=format_name,
            )
        mode |= capstone.CS_MODE_BIG_ENDIAN
    else:
        mode |= capstone.CS_MODE_LITTLE_ENDIAN

    return ArchitectureDescriptor(
        family=key.family,
        bits=key.bits,
        endianness=key.endianness,
        machine=machine,
        subtype=subtype,
        instruction_set=backend.instruction_set,
        capstone_arch=backend.capstone_arch,
        capstone_mode=mode,
        confidence=confidence,
        source=source,
    )
