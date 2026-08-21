"""Canonical Intermediate Representation (IR) models for RevForge Core.

All analysis stages normalize their results into these entities. Each entity
carries a deterministic ID, full coordinate mappings, confidence grading,
and traceable evidence references.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from revforge_core.binary.architecture import ArchitectureDescriptor
from revforge_core.binary.image import BinaryFormat
from revforge_core.core.confidence import Confidence
from revforge_core.core.evidence import Evidence
from revforge_core.ir.references import ReferenceIR


class BranchType(StrEnum):
    """Classification of instruction branch behavior."""

    NONE = "none"
    CALL = "call"
    RETURN = "return"
    UNCONDITIONAL_JUMP = "jump"
    CONDITIONAL_BRANCH = "conditional"
    INDIRECT_CALL = "indirect_call"
    INDIRECT_JUMP = "indirect_jump"
    TRAP = "trap"


class ArtifactIR(BaseModel):
    """Artifact metadata stored in IR."""

    model_config = ConfigDict(frozen=True)

    id: str
    sha256: str
    size: int
    path: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SectionIR(BaseModel):
    """Section metadata extracted from the binary image."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    name: str
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    file_offset: Optional[int] = Field(default=None, ge=0)
    raw_size: int = Field(default=0, ge=0)
    virtual_size: int = Field(ge=0)
    is_executable: bool = False
    is_readable: bool = True
    is_writable: bool = False
    alignment: int = 0x1000
    entropy: float = 0.0
    segment_name: Optional[str] = None


class SegmentIR(BaseModel):
    """Segment / Load command representation."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    name: str
    va: int = Field(ge=0)
    virtual_size: int = Field(ge=0)
    file_offset: int = Field(ge=0)
    file_size: int = Field(ge=0)
    is_executable: bool = False
    is_readable: bool = True
    is_writable: bool = False


class SymbolIR(BaseModel):
    """Symbol entry (imported, exported, or local)."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    name: str
    demangled_name: Optional[str] = None
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    size: int = Field(default=0, ge=0)
    is_function: bool = False
    is_imported: bool = False
    is_exported: bool = False
    binding: str = "GLOBAL"
    section_name: Optional[str] = None


class ImportIR(BaseModel):
    """Import table entry (DLL, DSO, or Dylib dependency)."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    module_name: str
    symbol_name: str
    ordinal: Optional[int] = None
    iat_va: Optional[int] = None
    iat_rva: Optional[int] = None


class ExportIR(BaseModel):
    """Export table entry."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    name: Optional[str] = None
    ordinal: Optional[int] = None
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    forwarder: Optional[str] = None


class RelocationIR(BaseModel):
    """Relocation entry in the image."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    reloc_type: str
    target_symbol: Optional[str] = None
    addend: int = 0


class InstructionIR(BaseModel):
    """Normalized disassembled machine instruction."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    function_id: Optional[str] = None
    block_id: Optional[str] = None
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    file_offset: Optional[int] = None
    size: int = Field(gt=0)
    mnemonic: str
    op_str: str
    bytes_hex: str
    branch_type: BranchType = BranchType.NONE
    target_va: Optional[int] = None
    is_branch: bool = False
    is_call: bool = False
    is_ret: bool = False


class BasicBlockIR(BaseModel):
    """Basic block graph node in control-flow graph."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    function_id: str
    start_va: int = Field(ge=0)
    end_va: int = Field(ge=0)
    start_rva: int = Field(ge=0)
    end_rva: int = Field(ge=0)
    instruction_ids: List[str] = Field(default_factory=list)
    predecessor_ids: List[str] = Field(default_factory=list)
    successor_ids: List[str] = Field(default_factory=list)
    terminator_type: BranchType = BranchType.NONE


class FunctionIR(BaseModel):
    """Canonical recovered function."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    name: str
    entry_va: int = Field(ge=0)
    entry_rva: int = Field(ge=0)
    size_bytes: int = Field(default=0, ge=0)
    basic_block_ids: List[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.CONFIRMED
    is_export: bool = False
    is_import_thunk: bool = False
    caller_ids: List[str] = Field(default_factory=list)
    callee_ids: List[str] = Field(default_factory=list)
    string_ref_ids: List[str] = Field(default_factory=list)


class DataObjectIR(BaseModel):
    """Global data object or literal pool element."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    size: int = Field(ge=0)
    type_hint: Optional[str] = None
    raw_hex: str = ""


class StringEntityIR(BaseModel):
    """Extracted text string with full coordinate frame & metadata."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    va: int = Field(ge=0)
    rva: int = Field(ge=0)
    file_offset: Optional[int] = None
    text: str
    encoding: str
    length: int = Field(ge=0)
    section_name: Optional[str] = None
    confidence: Confidence = Confidence.CONFIRMED
    xref_from_ids: List[str] = Field(default_factory=list)


class ClaimIR(BaseModel):
    """High-level analysis conclusion backed by evidence."""

    model_config = ConfigDict(frozen=True)

    id: str
    artifact_id: str
    claim_type: str
    summary: str
    confidence: Confidence = Confidence.CONFIRMED
    evidence_ids: List[str] = Field(default_factory=list)


class AnalysisRun(BaseModel):
    """Top-level workspace root containing all entities and execution metadata."""

    schema_version: str = "1.0.0"
    tool_name: str = "RevForge Core"
    tool_version: str = "0.1.0"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    artifact: ArtifactIR
    format: BinaryFormat
    architecture: ArchitectureDescriptor
    entry_point: int
    image_base: int

    sections: List[SectionIR] = Field(default_factory=list)
    segments: List[SegmentIR] = Field(default_factory=list)
    symbols: List[SymbolIR] = Field(default_factory=list)
    imports: List[ImportIR] = Field(default_factory=list)
    exports: List[ExportIR] = Field(default_factory=list)
    relocations: List[RelocationIR] = Field(default_factory=list)

    functions: Dict[str, FunctionIR] = Field(default_factory=dict)
    basic_blocks: Dict[str, BasicBlockIR] = Field(default_factory=dict)
    instructions: Dict[str, InstructionIR] = Field(default_factory=dict)
    strings: Dict[str, StringEntityIR] = Field(default_factory=dict)
    references: Dict[str, ReferenceIR] = Field(default_factory=dict)
    data_objects: Dict[str, DataObjectIR] = Field(default_factory=dict)

    evidence: List[Evidence] = Field(default_factory=list)
    claims: List[ClaimIR] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)

