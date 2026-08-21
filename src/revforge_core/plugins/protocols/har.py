"""HTTP Archive (HAR) log parser plugin."""

from __future__ import annotations

import json
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus


class HarPlugin:
    """Parses and indexes HTTP Archive (.har) network traces."""

    plugin_id = "revforge.protocols.har"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        if artifact.path.suffix.lower() == ".har":
            return True
        if header.strip().startswith(b"{") and b'"log"' in header and b'"entries"' in header:
            return True
        return False

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        try:
            content = context.artifact.path.read_text(encoding="utf-8")
            data = json.loads(content)
            entries = data.get("log", {}).get("entries", [])

            endpoints = []
            for entry in entries[:50]:
                req = entry.get("request", {})
                res = entry.get("response", {})
                endpoints.append(
                    {
                        "method": req.get("method"),
                        "url": req.get("url"),
                        "status": res.get("status"),
                        "mimeType": res.get("content", {}).get("mimeType"),
                    }
                )

            context.metadata["har"] = {
                "entries_count": len(entries),
                "endpoints": endpoints,
            }

            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.SUCCESS,
                provided_capabilities=self.capabilities(),
                message=f"HAR log parsed: {len(entries)} HTTP entries indexed",
            )
        except Exception as e:
            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.FAILED,
                error=str(e),
            )
