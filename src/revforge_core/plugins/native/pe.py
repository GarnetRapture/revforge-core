"""PE container parser.

The COFF machine field determines family, width and byte order together — PE
does not carry an independent byte-order flag — so a machine value with no
backend is the only reason this parser rejects an otherwise intact file.
"""

from __future__ import annotations

import struct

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

_DOS_MAGIC = b"MZ"
_PE_SIGNATURE = b"PE\x00\x00"

_OFFSET_DOS_MAGIC = 0
_OFFSET_LFANEW = 0x3C
_LFANEW_SIZE = 4
_PE_SIGNATURE_SIZE = 4
_MACHINE_FIELD_SIZE = 2

# Every PE target is little-endian; the format has no field to say otherwise.
_ARCH_MAP: dict[lief.PE.Header.MACHINE_TYPES, tuple[ArchitectureFamily, int]] = {
    lief.PE.Header.MACHINE_TYPES.I386: (ArchitectureFamily.X86, 32),
    lief.PE.Header.MACHINE_TYPES.AMD64: (ArchitectureFamily.X86, 64),
    lief.PE.Header.MACHINE_TYPES.ARMNT: (ArchitectureFamily.ARM, 32),
    lief.PE.Header.MACHINE_TYPES.ARM64: (ArchitectureFamily.ARM, 64),
}


class PeParser:
    """Identifies PE executables and dynamic libraries."""

    parser_id = "revforge.native.pe"
    version = "1.0.0"
    format = BinaryFormat.PE

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Return whether the file carries a DOS stub that points at a PE header.

        Checking the ``MZ`` magic alone would also match plain DOS executables,
        so the PE signature that ``e_lfanew`` points to is verified as well.
        """
        if not header.startswith(_DOS_MAGIC):
            return False
        signature_offset = _read_lfanew(header)
        if signature_offset is None:
            return False
        return header[signature_offset : signature_offset + _PE_SIGNATURE_SIZE] == _PE_SIGNATURE

    def identify(self, artifact: Artifact, header: bytes) -> IdentificationReport:
        binary = lief.PE.parse(str(artifact.path))
        if binary is None:
            raise MalformedBinaryError(
                "PE signature is present but the file could not be parsed",
                path=artifact.path,
            )

        machine = binary.header.machine
        machine_name = _machine_name(machine)
        mapped = _ARCH_MAP.get(machine)
        if mapped is None:
            raise UnsupportedArchitectureError(
                f"PE machine {machine_name} has no analysis backend",
                machine=machine_name,
                format_name=self.format.value,
            )

        family, bits = mapped
        architecture = resolve_architecture(
            key=ArchitectureKey(
                family=family, bits=bits, endianness=Endianness.LITTLE
            ),
            machine=machine_name,
            source=self.parser_id,
            format_name=self.format.value,
        )

        signature_offset = _read_lfanew(header)
        if signature_offset is None:
            raise MalformedBinaryError(
                "e_lfanew could not be read from the DOS header",
                path=artifact.path,
            )

        evidence = (
            Evidence.from_field(
                description="DOS header magic at file start",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_DOS_MAGIC,
                size=len(_DOS_MAGIC),
                kind=EvidenceKind.FORMAT_MAGIC,
            ),
            Evidence.from_field(
                description=f"e_lfanew = {signature_offset:#x}, locating the PE header",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_LFANEW,
                size=_LFANEW_SIZE,
            ),
            Evidence.from_field(
                description="PE signature at e_lfanew",
                source=self.parser_id,
                data=header,
                offset=signature_offset,
                size=_PE_SIGNATURE_SIZE,
                kind=EvidenceKind.FORMAT_MAGIC,
            ),
            Evidence.from_field(
                description=(
                    f"COFF Machine = {machine_name} -> {family} family, {bits}-bit"
                ),
                source=self.parser_id,
                data=header,
                offset=signature_offset + _PE_SIGNATURE_SIZE,
                size=_MACHINE_FIELD_SIZE,
            ),
            Evidence.derived(
                description="PE defines no byte-order field; all PE targets are little-endian",
                source=self.parser_id,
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


def _read_lfanew(header: bytes) -> int | None:
    """Read e_lfanew, or return None if it is absent or points outside ``header``."""
    end = _OFFSET_LFANEW + _LFANEW_SIZE
    if len(header) < end:
        return None
    (offset,) = struct.unpack_from("<I", header, _OFFSET_LFANEW)
    if offset + _PE_SIGNATURE_SIZE > len(header):
        return None
    return offset


def _machine_name(machine: lief.PE.Header.MACHINE_TYPES) -> str:
    """Name a COFF machine value, including values LIEF has no name for."""
    try:
        return machine.name
    except (AttributeError, ValueError):
        return f"MACHINE_{int(machine):#06x}"
