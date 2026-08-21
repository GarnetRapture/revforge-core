"""The contract every container-format parser and analysis plugin implements.

A parser answers two questions about a file: whether it recognises the format,
and — if so — what the file is. Keeping recognition (:meth:`FormatParser.probe`)
separate from identification means the orchestrator can pick a parser without
any parser having to guess at another's format.
"""

from __future__ import annotations

from typing import Protocol, Set, runtime_checkable

from revforge_core.binary.image import Artifact, BinaryFormat, IdentificationReport
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult


@runtime_checkable
class FormatParser(Protocol):
    """Recognises and identifies one container format."""

    parser_id: str
    """Stable identifier, recorded on every report this parser produces."""

    version: str
    """Version of the parser, so results can be traced to the code that made them."""

    format: BinaryFormat
    """The container format this parser handles."""

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Return whether this parser recognises the file."""
        ...

    def identify(self, artifact: Artifact, header: bytes) -> IdentificationReport:
        """Identify a file this parser has already recognised."""
        ...


@runtime_checkable
class AnalysisPlugin(Protocol):
    """An analysis pass extending or transforming the canonical IR."""

    plugin_id: str
    version: str

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        """Return whether this plugin applies to the target artifact."""
        ...

    def capabilities(self) -> Set[Capability]:
        """Set of capabilities this plugin provides upon successful execution."""
        ...

    def requires(self) -> Set[Capability]:
        """Set of capabilities required before this plugin can execute."""
        ...

    def analyze(self, context: AnalysisContext) -> PluginResult:
        """Run analysis on the given context."""
        ...

