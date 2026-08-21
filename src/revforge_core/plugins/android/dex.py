"""Dalvik Executable (DEX) header and bytecode metadata analyzer plugin."""

from __future__ import annotations

import struct
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

_DEX_MAGIC_PREFIX = b"dex\n"


class DexPlugin:
    """Probes and analyzes standalone DEX files or embedded DEX streams."""

    plugin_id = "revforge.android.dex"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Probe for DEX magic prefix: 'dex\n035\0' to 'dex\n039\0'."""
        return header.startswith(_DEX_MAGIC_PREFIX) and len(header) >= 8

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED, Capability.SYMBOLS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        data = context.artifact.path.read_bytes()
        if len(data) < 0x70:
            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.FAILED,
                error="DEX file too small (< 112 bytes)",
            )

        magic = data[:8].decode("latin-1", errors="replace")
        checksum = struct.unpack_from("<I", data, 8)[0]
        sha1_sig = data[12:32].hex()
        file_size = struct.unpack_from("<I", data, 32)[0]
        header_size = struct.unpack_from("<I", data, 36)[0]

        string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
        type_ids_size, type_ids_off = struct.unpack_from("<II", data, 64)
        proto_ids_size, proto_ids_off = struct.unpack_from("<II", data, 72)
        field_ids_size, field_ids_off = struct.unpack_from("<II", data, 80)
        method_ids_size, method_ids_off = struct.unpack_from("<II", data, 88)
        class_defs_size, class_defs_off = struct.unpack_from("<II", data, 96)

        context.metadata["dex"] = {
            "magic": magic,
            "checksum": hex(checksum),
            "sha1": sha1_sig,
            "file_size": file_size,
            "header_size": header_size,
            "string_ids_count": string_ids_size,
            "type_count": type_ids_size,
            "proto_count": proto_ids_size,
            "field_count": field_ids_size,
            "method_count": method_ids_size,
            "class_count": class_defs_size,
        }

        return PluginResult(
            plugin_id=self.plugin_id,
            status=PluginStatus.SUCCESS,
            provided_capabilities=self.capabilities(),
            message=f"DEX parsed: {class_defs_size} classes, {method_ids_size} methods, {string_ids_size} strings",
        )
