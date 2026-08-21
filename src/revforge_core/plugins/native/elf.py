"""ELF container parser.

Width and byte order come from ``e_ident``, not from the machine type, because
ELF genuinely uses the same machine value at both widths and both byte orders.
Where the two disagree the file is rejected as malformed rather than resolved by
preferring one field over the other.
"""

from __future__ import annotations

import lief

from revforge_core.binary.architecture import (
    ArchitectureFamily,
    ArchitectureKey,
    Endianness,
    resolve_architecture,
)
from revforge_core.binary.image import Artifact, BinaryFormat, IdentificationReport
from revforge_core.core.errors import MalformedBinaryError, UnsupportedArchitectureError
from revforge_core.core.evidence import Evidence, EvidenceKind

_ELF_MAGIC = b"\x7fELF"

# Offsets of the fields quoted as evidence, per the ELF specification.
_OFFSET_MAGIC = 0
_OFFSET_CLASS = 4
_OFFSET_DATA = 5
_OFFSET_MACHINE = 18

# Machine values with a backend. The width each implies is checked against
# e_ident[EI_CLASS]; a mismatch means the header contradicts itself.
_ARCH_MAP: dict[lief.ELF.ARCH, tuple[ArchitectureFamily, int]] = {
    lief.ELF.ARCH.I386: (ArchitectureFamily.X86, 32),
    lief.ELF.ARCH.X86_64: (ArchitectureFamily.X86, 64),
    lief.ELF.ARCH.ARM: (ArchitectureFamily.ARM, 32),
    lief.ELF.ARCH.AARCH64: (ArchitectureFamily.ARM, 64),
}

_CLASS_BITS: dict[lief.ELF.Header.CLASS, int] = {
    lief.ELF.Header.CLASS.ELF32: 32,
    lief.ELF.Header.CLASS.ELF64: 64,
}

_DATA_ENDIANNESS: dict[lief.ELF.Header.ELF_DATA, Endianness] = {
    lief.ELF.Header.ELF_DATA.LSB: Endianness.LITTLE,
    lief.ELF.Header.ELF_DATA.MSB: Endianness.BIG,
}


class ElfParser:
    """Identifies ELF executables and shared objects."""

    parser_id = "revforge.native.elf"
    version = "1.0.0"
    format = BinaryFormat.ELF

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Return whether the file starts with the ELF magic number."""
        return header.startswith(_ELF_MAGIC)

    def identify(self, artifact: Artifact, header: bytes) -> IdentificationReport:
        binary = lief.ELF.parse(str(artifact.path))
        if binary is None:
            raise MalformedBinaryError(
                "ELF magic is present but the file could not be parsed",
                path=artifact.path,
            )

        elf_header = binary.header
        machine = elf_header.machine_type
        identity_class = elf_header.identity_class
        identity_data = elf_header.identity_data

        bits = _CLASS_BITS.get(identity_class)
        if bits is None:
            raise MalformedBinaryError(
                f"e_ident[EI_CLASS] is {identity_class!r}, which names no ELF class",
                path=artifact.path,
            )

        endianness = _DATA_ENDIANNESS.get(identity_data)
        if endianness is None:
            raise MalformedBinaryError(
                f"e_ident[EI_DATA] is {identity_data!r}, which names no byte order",
                path=artifact.path,
            )

        machine_name = _machine_name(machine)
        mapped = _ARCH_MAP.get(machine)
        if mapped is None:
            raise UnsupportedArchitectureError(
                f"ELF machine {machine_name} has no analysis backend",
                machine=machine_name,
                format_name=self.format.value,
            )

        family, machine_bits = mapped
        if machine_bits != bits:
            raise MalformedBinaryError(
                f"e_machine {machine_name} implies {machine_bits}-bit but "
                f"e_ident[EI_CLASS] declares {bits}-bit",
                path=artifact.path,
            )

        architecture = resolve_architecture(
            key=ArchitectureKey(family=family, bits=bits, endianness=endianness),
            machine=machine_name,
            source=self.parser_id,
            format_name=self.format.value,
        )

        evidence = (
            Evidence.from_field(
                description="ELF magic number at file start",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_MAGIC,
                size=4,
                kind=EvidenceKind.FORMAT_MAGIC,
            ),
            Evidence.from_field(
                description=f"e_ident[EI_CLASS] = {identity_class!r} -> {bits}-bit",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_CLASS,
                size=1,
            ),
            Evidence.from_field(
                description=f"e_ident[EI_DATA] = {identity_data!r} -> {endianness}-endian",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_DATA,
                size=1,
            ),
            Evidence.from_field(
                description=f"e_machine = {machine_name} -> {family} family",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_MACHINE,
                size=2,
            ),
        )

        return IdentificationReport(
            artifact=artifact,
            format=self.format,
            architecture=architecture,
            entry_point=binary.entrypoint,
            image_base=binary.imagebase,
            parser=self.parser_id,
            parser_version=self.version,
            evidence=evidence,
        )


def _machine_name(machine: lief.ELF.ARCH) -> str:
    """Name an e_machine value, including values LIEF has no name for."""
    try:
        return machine.name
    except (AttributeError, ValueError):
        return f"EM_{int(machine)}"
