"""Android APK container and manifest analyzer plugin."""

from __future__ import annotations

import zipfile
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus


class ApkPlugin:
    """Probes and analyzes Android APK packages, extracting manifest, native libs, and assets."""

    plugin_id = "revforge.android.apk"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Probe for ZIP signature containing AndroidManifest.xml."""
        if not header.startswith(b"PK\x03\x04"):
            return False
        try:
            with zipfile.ZipFile(artifact.path, "r") as z:
                names = z.namelist()
                return "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names)
        except Exception:
            return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED, Capability.SYMBOLS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        try:
            with zipfile.ZipFile(context.artifact.path, "r") as z:
                names = z.namelist()
                dex_files = [n for n in names if n.endswith(".dex")]
                native_libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
                assets = [n for n in names if n.startswith("assets/")]

                # Record observations in context metadata
                context.metadata["android"] = {
                    "dex_count": len(dex_files),
                    "dex_files": dex_files,
                    "native_libraries": native_libs,
                    "assets_count": len(assets),
                }

                return PluginResult(
                    plugin_id=self.plugin_id,
                    status=PluginStatus.SUCCESS,
                    provided_capabilities=self.capabilities(),
                    message=f"APK parsed: {len(dex_files)} DEX files, {len(native_libs)} native libs",
                )
        except Exception as e:
            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.FAILED,
                error=str(e),
            )
