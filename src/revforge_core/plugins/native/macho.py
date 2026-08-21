"""Mach-O container parser.

Handles both 32-bit and 64-bit Mach-O binaries, detecting architecture from
cputype/cpusubtype headers, validating endianness via magic bytes, and
extracting load commands for entrypoint and segments.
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

_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBAFECA

_CPU_ARCH_ABI64 = 0x01000000
_CPU_TYPE_X86 = 7
_CPU_TYPE_X86_64 = _CPU_TYPE_X86 | _CPU_ARCH_ABI64
_CPU_TYPE_ARM = 12
_CPU_TYPE_ARM64 = _CPU_TYPE_ARM | _CPU_ARCH_ABI64

_OFFSET_MAGIC = 0
_OFFSET_CPUTYPE = 4
_OFFSET_CPUSUBTYPE = 8


class MachoParser:
    """Identifies Mach-O executables, dylibs, and object files."""

    parser_id = "revforge.native.macho"
    version = "1.0.0"
    format = BinaryFormat.MACHO

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Return whether the file starts with Mach-O magic numbers."""
        if len(header) < 4:
            return False
        (magic,) = struct.unpack(">I", header[:4])
        return magic in (
            _MH_MAGIC,
            _MH_CIGAM,
            _MH_MAGIC_64,
            _MH_CIGAM_64,
            _FAT_MAGIC,
            _FAT_CIGAM,
            _FAT_MAGIC_64,
            _FAT_CIGAM_64,
        )

    def identify(self, artifact: Artifact, header: bytes) -> IdentificationReport:
        if len(header) < 12:
            raise MalformedBinaryError(
                "Mach-O header is truncated (< 12 bytes)",
                path=artifact.path,
            )

        # Determine magic and endianness directly from header bytes
        (magic_be,) = struct.unpack(">I", header[:4])
        endianness: Endianness
        bits: int

        if magic_be in (_MH_MAGIC_64, _MH_MAGIC):
            endianness = Endianness.BIG
            bits = 64 if magic_be == _MH_MAGIC_64 else 32
            _unpack_fmt = ">"
        elif magic_be in (_MH_CIGAM_64, _MH_CIGAM):
            endianness = Endianness.LITTLE
            bits = 64 if magic_be == _MH_CIGAM_64 else 32
            _unpack_fmt = "<"
        elif magic_be in (_FAT_MAGIC, _FAT_CIGAM, _FAT_MAGIC_64, _FAT_CIGAM_64):
            # Universal / Fat Mach-O: let LIEF parse fat binary or parse first slice
            endianness = Endianness.LITTLE
            bits = 64
            _unpack_fmt = "<"

        else:
            raise MalformedBinaryError(
                f"Invalid Mach-O magic: {header[:4].hex()}",
                path=artifact.path,
            )

        # Parse with LIEF
        parsed = lief.MachO.parse(str(artifact.path))
        if parsed is None or len(parsed) == 0:
            raise MalformedBinaryError(
                "Mach-O magic is present but LIEF could not parse the binary",
                path=artifact.path,
            )

        binary = parsed[0]
        header_obj = binary.header
        cpu_type_int = int(header_obj.cpu_type)
        cpu_subtype_int = int(header_obj.cpu_subtype)

        # Map cpu type to architecture
        family: ArchitectureFamily
        arch_bits: int
        if cpu_type_int in (_CPU_TYPE_X86_64,):
            family = ArchitectureFamily.X86
            arch_bits = 64
        elif cpu_type_int in (_CPU_TYPE_X86,):
            family = ArchitectureFamily.X86
            arch_bits = 32
        elif cpu_type_int in (_CPU_TYPE_ARM64,):
            family = ArchitectureFamily.ARM
            arch_bits = 64
        elif cpu_type_int in (_CPU_TYPE_ARM,):
            family = ArchitectureFamily.ARM
            arch_bits = 32
        else:
            machine_name = f"CPU_TYPE_0x{cpu_type_int:x}"
            raise UnsupportedArchitectureError(
                f"Mach-O cpu_type 0x{cpu_type_int:x} has no analysis backend",
                machine=machine_name,
                format_name=self.format.value,
            )

        machine_name = f"{family.value}_{arch_bits}"
        architecture = resolve_architecture(
            key=ArchitectureKey(family=family, bits=arch_bits, endianness=endianness),
            machine=machine_name,
            source=self.parser_id,
            format_name=self.format.value,
            subtype=f"0x{cpu_subtype_int:x}",
        )

        entry_point = binary.entrypoint if hasattr(binary, "entrypoint") else 0
        image_base = binary.imagebase if hasattr(binary, "imagebase") else 0

        evidence = (
            Evidence.from_field(
                description=f"Mach-O magic = {header[:4].hex()} -> {bits}-bit, {endianness.value}-endian",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_MAGIC,
                size=4,
                kind=EvidenceKind.FORMAT_MAGIC,
            ),
            Evidence.from_field(
                description=f"Mach-O cputype = 0x{cpu_type_int:x} -> {family.value} {arch_bits}-bit",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_CPUTYPE,
                size=4,
            ),
            Evidence.from_field(
                description=f"Mach-O cpusubtype = 0x{cpu_subtype_int:x}",
                source=self.parser_id,
                data=header,
                offset=_OFFSET_CPUSUBTYPE,
                size=4,
            ),
        )

        return IdentificationReport(
            artifact=artifact,
            format=self.format,
            architecture=architecture,
            entry_point=entry_point,
            image_base=image_base,
            parser=self.parser_id,
            parser_version=self.version,
            evidence=evidence,
        )
