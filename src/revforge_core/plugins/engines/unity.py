"""Unity engine runtime and asset bundle detector plugin."""

from __future__ import annotations

import re
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

_UNITY_BUNDLE_MAGICS = (b"UnityFS", b"UnityRaw", b"UnityWeb")
_UNITY_VERSION_REGEX = re.compile(rb"(\d{4}\.\d+\.\d+[a-z]\d+)")


class UnityEnginePlugin:
    """Detects Unity engine signatures, engine version strings, and AssetBundle headers."""

    plugin_id = "revforge.engines.unity"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        for magic in _UNITY_BUNDLE_MAGICS:
            if header.startswith(magic):
                return True
        # Check for Unity string in header / binary
        if b"UnityPlayer" in header or b"Unity" in artifact.path.name:
            return True
        return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        data = context.artifact.path.read_bytes()[:1024 * 1024]
        version_match = _UNITY_VERSION_REGEX.search(data)
        unity_version = version_match.group(1).decode("ascii") if version_match else "Unknown"

        is_asset_bundle = any(data.startswith(m) for m in _UNITY_BUNDLE_MAGICS)

        context.metadata["unity"] = {
            "version": unity_version,
            "is_asset_bundle": is_asset_bundle,
        }

        return PluginResult(
            plugin_id=self.plugin_id,
            status=PluginStatus.SUCCESS,
            provided_capabilities=self.capabilities(),
            message=f"Unity Engine artifact detected (Version: {unity_version}, AssetBundle: {is_asset_bundle})",
        )
