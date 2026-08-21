"""ZIP, TAR, and general archive format inspector plugin."""

from __future__ import annotations

import tarfile
from typing import Set
import zipfile

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus


class ArchivePlugin:
    """Detects and inspects ZIP and TAR archives."""

    plugin_id = "revforge.data.archives"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        if header.startswith(b"PK\x03\x04"):
            return True
        if len(header) >= 265 and header[257:262] == b"ustar":
            return True
        if header.startswith(b"\x1f\x8b"):
            return True
        return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        entries = []
        path = context.artifact.path
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path, "r") as z:
                    for info in z.infolist()[:100]:
                        entries.append(
                            {
                                "name": info.filename,
                                "size": info.file_size,
                                "compressed_size": info.compress_size,
                            }
                        )
            elif tarfile.is_tarfile(path):
                with tarfile.open(path, "r:*") as t:
                    for member in t.getmembers()[:100]:
                        entries.append(
                            {
                                "name": member.name,
                                "size": member.size,
                                "is_dir": member.isdir(),
                            }
                        )

            context.metadata["archive"] = {
                "entries_count": len(entries),
                "entries": entries,
            }

            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.SUCCESS,
                provided_capabilities=self.capabilities(),
                message=f"Archive inspected: {len(entries)} items indexed",
            )
        except Exception as e:
            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.FAILED,
                error=str(e),
            )
