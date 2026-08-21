"""Capability definitions and analysis context contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Dict, Optional, Set

from revforge_core.binary.image import Artifact, IdentificationReport

if TYPE_CHECKING:
    from revforge_core.binary.loader import BinaryLoader
    from revforge_core.ir.models import AnalysisRun



class Capability(StrEnum):
    """Execution capabilities provided or required by plugins."""

    FILE_IDENTIFIED = "file_identified"
    MEMORY_MAPPED = "memory_mapped"
    DISASSEMBLED = "disassembled"
    FUNCTIONS_RECOVERED = "functions_recovered"
    CFG_BUILT = "cfg_built"
    STRINGS_EXTRACTED = "strings_extracted"
    SYMBOLS_EXTRACTED = "symbols_extracted"
    IMPORTS_EXTRACTED = "imports_extracted"
    EXPORTS_EXTRACTED = "exports_extracted"
    XREFS_BUILT = "xrefs_built"
    PERSISTED = "persisted"
    VERIFIED = "verified"


class PluginStatus(StrEnum):
    """Execution outcome status for a plugin pass."""

    SUCCESS = "success"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class AnalysisContext:
    """Execution state passed through the analysis pipeline."""

    artifact: Artifact
    report: Optional[IdentificationReport] = None
    loader: Optional[BinaryLoader] = None
    analysis_run: Optional[AnalysisRun] = None
    available_capabilities: Set[Capability] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PluginResult:
    """Outcome of running a plugin."""

    plugin_id: str
    status: PluginStatus
    provided_capabilities: Set[Capability] = field(default_factory=set)
    message: str = ""
    error: Optional[str] = None
