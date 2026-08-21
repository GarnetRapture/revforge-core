""".NET Managed Assembly analyzer plugin."""

from __future__ import annotations

import struct
from typing import Set

import lief

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

_BSJB_MAGIC = b"BSJB"


class DotNetPlugin:
    """Detects and inspects .NET CLR headers and ECMA-335 metadata streams."""

    plugin_id = "revforge.managed.dotnet"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Check if binary is a PE carrying a non-empty CLR Runtime Header or BSJB stream."""
        if not header.startswith(b"MZ"):
            return False
        try:
            parsed = lief.PE.parse(str(artifact.path))
            if parsed is None or not hasattr(parsed, "data_directories"):
                return False
            # Data Directory 14 is CLR Runtime Header
            if len(parsed.data_directories) > 14:
                clr_dir = parsed.data_directories[14]
                if clr_dir.size > 0 and clr_dir.rva > 0:
                    return True
            # Fallback: scan for BSJB magic
            content = artifact.path.read_bytes()
            return _BSJB_MAGIC in content
        except Exception:
            return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.SYMBOLS_EXTRACTED, Capability.STRINGS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED, Capability.MEMORY_MAPPED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        data = context.artifact.path.read_bytes()
        bsjb_pos = data.find(_BSJB_MAGIC)
        version_str = "Unknown"

        if bsjb_pos != -1 and bsjb_pos + 16 < len(data):
            # Read metadata version string length at bsjb_pos + 12
            vlen = struct.unpack_from("<I", data, bsjb_pos + 12)[0]
            if bsjb_pos + 16 + vlen <= len(data):
                version_raw = data[bsjb_pos + 16 : bsjb_pos + 16 + vlen]
                version_str = version_raw.rstrip(b"\x00").decode("utf-8", errors="replace")

        context.metadata["dotnet"] = {
            "is_managed": True,
            "runtime_version": version_str,
            "bsjb_offset": bsjb_pos if bsjb_pos != -1 else None,
        }

        return PluginResult(
            plugin_id=self.plugin_id,
            status=PluginStatus.SUCCESS,
            provided_capabilities=self.capabilities(),
            message=f".NET Assembly detected: CLR runtime {version_str}",
        )
