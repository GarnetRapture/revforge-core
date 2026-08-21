"""Resource and embedded asset metadata extractor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from revforge_core.binary.loader import BinaryLoader


@dataclass
class ResourceEntry:
    id_or_name: str
    resource_type: str
    rva: int
    size: int


class ResourceExtractor:
    """Extracts embedded resource trees (e.g. PE resources)."""

    def __init__(self, loader: BinaryLoader, artifact_id: str):
        self.loader = loader
        self.artifact_id = artifact_id

    def extract_resources(self) -> List[ResourceEntry]:
        entries: List[ResourceEntry] = []
        lief_bin = self.loader.binary

        if hasattr(lief_bin, "resources_manager") and lief_bin.resources_manager:
            mgr = lief_bin.resources_manager
            # Manifest
            if hasattr(mgr, "has_manifest") and mgr.has_manifest:
                manifest_str = mgr.manifest if hasattr(mgr, "manifest") else ""
                entries.append(ResourceEntry("manifest", "MANIFEST", 0, len(manifest_str)))

        return entries
