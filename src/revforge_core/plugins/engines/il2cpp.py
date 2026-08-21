"""Unity IL2CPP global-metadata.dat analyzer plugin."""

from __future__ import annotations

import struct
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

_IL2CPP_METADATA_MAGIC = 0xFAB11BAF


class IL2CppPlugin:
    """Parses Unity IL2CPP global-metadata.dat files."""

    plugin_id = "revforge.engines.il2cpp"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        if len(header) < 8:
            return False
        (magic,) = struct.unpack("<I", header[:4])
        return magic == _IL2CPP_METADATA_MAGIC or "global-metadata" in artifact.path.name.lower()

    def capabilities(self) -> Set[Capability]:
        return {Capability.SYMBOLS_EXTRACTED, Capability.STRINGS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        data = context.artifact.path.read_bytes()
        if len(data) < 128:
            return PluginResult(plugin_id=self.plugin_id, status=PluginStatus.FAILED, error="Metadata file truncated")

        magic, version = struct.unpack_from("<II", data, 0)
        if magic != _IL2CPP_METADATA_MAGIC:
            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.FAILED,
                error=f"Invalid IL2CPP magic: 0x{magic:X}",
            )

        # Common header offsets across v24-v29
        string_literal_offset, string_literal_size = struct.unpack_from("<II", data, 8)
        string_literal_data_offset, string_literal_data_size = struct.unpack_from("<II", data, 16)
        type_defs_offset, type_defs_size = struct.unpack_from("<II", data, 40)
        method_defs_offset, method_defs_size = struct.unpack_from("<II", data, 48)

        context.metadata["il2cpp"] = {
            "metadata_version": version,
            "type_definitions_bytes": type_defs_size,
            "method_definitions_bytes": method_defs_size,
            "string_literal_count": string_literal_size // 8 if string_literal_size > 0 else 0,
        }

        return PluginResult(
            plugin_id=self.plugin_id,
            status=PluginStatus.SUCCESS,
            provided_capabilities=self.capabilities(),
            message=f"IL2CPP metadata parsed (Version {version}, TypeDefs size: {type_defs_size} bytes)",
        )
