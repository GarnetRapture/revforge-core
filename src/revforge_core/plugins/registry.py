"""Plugin and format parser registry with dynamic capability resolution."""

from __future__ import annotations

from typing import Dict, List, Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import Capability
from revforge_core.core.errors import UnsupportedFormatError
from revforge_core.plugins.base import AnalysisPlugin, FormatParser
from revforge_core.plugins.android.apk import ApkPlugin
from revforge_core.plugins.android.dex import DexPlugin
from revforge_core.plugins.data.archives import ArchivePlugin
from revforge_core.plugins.data.sqlite import SQLiteDataPlugin
from revforge_core.plugins.engines.il2cpp import IL2CppPlugin
from revforge_core.plugins.engines.unity import UnityEnginePlugin
from revforge_core.plugins.managed.dotnet import DotNetPlugin
from revforge_core.plugins.managed.java import JavaClassPlugin
from revforge_core.plugins.native.elf import ElfParser
from revforge_core.plugins.native.macho import MachoParser
from revforge_core.plugins.native.pe import PeParser
from revforge_core.plugins.protocols.har import HarPlugin
from revforge_core.plugins.protocols.protobuf import ProtobufPlugin


class PluginRegistry:
    """Central registry for format parsers and analysis plugins."""

    def __init__(self):
        self._parsers: Dict[str, FormatParser] = {}
        self._plugins: Dict[str, AnalysisPlugin] = {}
        self._register_default_parsers()
        self._register_default_plugins()

    def _register_default_parsers(self) -> None:
        """Register core native executable parsers."""
        self.register_parser(PeParser())
        self.register_parser(ElfParser())
        self.register_parser(MachoParser())

    def _register_default_plugins(self) -> None:
        """Register all default analysis plugins."""
        self.register_plugin(ApkPlugin())
        self.register_plugin(DexPlugin())
        self.register_plugin(DotNetPlugin())
        self.register_plugin(JavaClassPlugin())
        self.register_plugin(UnityEnginePlugin())
        self.register_plugin(IL2CppPlugin())
        self.register_plugin(ProtobufPlugin())
        self.register_plugin(HarPlugin())
        self.register_plugin(SQLiteDataPlugin())
        self.register_plugin(ArchivePlugin())


    def register_parser(self, parser: FormatParser) -> None:
        """Register a format parser."""
        self._parsers[parser.parser_id] = parser

    def register_plugin(self, plugin: AnalysisPlugin) -> None:
        """Register an analysis plugin."""
        self._plugins[plugin.plugin_id] = plugin

    def list_parsers(self) -> List[FormatParser]:
        """Return all registered format parsers."""
        return list(self._parsers.values())

    def list_plugins(self) -> List[AnalysisPlugin]:
        """Return all registered analysis plugins."""
        return list(self._plugins.values())

    def select_parser(self, artifact: Artifact, header: bytes) -> FormatParser:
        """Probe registered parsers to find the matching format parser for artifact."""
        for parser in self._parsers.values():
            if parser.probe(artifact, header):
                return parser

        raise UnsupportedFormatError(
            f"No registered parser recognised format for '{artifact.path.name}'",
            path=artifact.path,
        )

    def resolve_plugins_for_artifact(
        self,
        artifact: Artifact,
        header: bytes,
    ) -> List[AnalysisPlugin]:
        """Select applicable analysis plugins and order them by dependency requirements."""
        applicable: List[AnalysisPlugin] = []
        for plugin in self._plugins.values():
            if plugin.probe(artifact, header):
                applicable.append(plugin)

        # Topological ordering based on requires / capabilities
        ordered: List[AnalysisPlugin] = []
        satisfied_caps: Set[Capability] = {Capability.FILE_IDENTIFIED, Capability.MEMORY_MAPPED}
        pending = list(applicable)

        max_iterations = len(pending) * 2 + 1
        for _ in range(max_iterations):
            if not pending:
                break
            ready = [p for p in pending if p.requires().issubset(satisfied_caps)]
            if not ready:
                # Add remaining anyway to allow partial passes
                ordered.extend(pending)
                break
            for p in ready:
                ordered.append(p)
                satisfied_caps.update(p.capabilities())
                pending.remove(p)

        return ordered
