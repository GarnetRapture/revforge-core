"""Java .class bytecode file analyzer plugin."""

from __future__ import annotations

import struct
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

_JAVA_MAGIC = 0xCAFEBABE

_JAVA_VERSION_MAP = {
    45: "Java 1.1",
    46: "Java 1.2",
    47: "Java 1.3",
    48: "Java 1.4",
    49: "Java 5",
    50: "Java 6",
    51: "Java 7",
    52: "Java 8",
    53: "Java 9",
    54: "Java 10",
    55: "Java 11",
    56: "Java 12",
    57: "Java 13",
    58: "Java 14",
    59: "Java 15",
    60: "Java 16",
    61: "Java 17",
    62: "Java 18",
    63: "Java 19",
    64: "Java 20",
    65: "Java 21",
    66: "Java 22",
}


class JavaClassPlugin:
    """Detects and parses Java .class binary headers and constant pool dimensions."""

    plugin_id = "revforge.managed.java"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        if len(header) < 8:
            return False
        (magic,) = struct.unpack(">I", header[:4])
        # Disambiguate from Mach-O fat binary which also uses 0xCAFEBABE
        if magic == _JAVA_MAGIC:
            minor, major = struct.unpack(">HH", header[4:8])
            return 45 <= major <= 70
        return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED, Capability.SYMBOLS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        data = context.artifact.path.read_bytes()
        if len(data) < 10:
            return PluginResult(plugin_id=self.plugin_id, status=PluginStatus.FAILED, error="File truncated")

        minor, major, cp_count = struct.unpack(">HHH", data[4:10])
        java_version = _JAVA_VERSION_MAP.get(major, f"Major {major}")

        context.metadata["java_class"] = {
            "major_version": major,
            "minor_version": minor,
            "target_version": java_version,
            "constant_pool_count": cp_count,
        }

        return PluginResult(
            plugin_id=self.plugin_id,
            status=PluginStatus.SUCCESS,
            provided_capabilities=self.capabilities(),
            message=f"Java class file ({java_version}, CP entries: {cp_count})",
        )
