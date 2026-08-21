"""Typed cross-reference definitions for the canonical IR."""

from __future__ import annotations

from enum import StrEnum
from pydantic import BaseModel, ConfigDict, Field

from revforge_core.core.confidence import Confidence


class ReferenceType(StrEnum):
    """Categorization of a cross-reference in binary code or metadata."""

    CALL = "call"
    JUMP = "jump"
    READ = "read"
    WRITE = "write"
    ADDRESS_OF = "address_of"
    STRING_REF = "string_ref"
    IMPORT_REF = "import_ref"
    EXPORT_REF = "export_ref"
    RELOCATION_REF = "relocation_ref"
    VTABLE_REF = "vtable_ref"
    FUNCTION_POINTER = "function_pointer"
    RESOURCE_REF = "resource_ref"
    UNKNOWN = "unknown"


class ReferenceIR(BaseModel):
    """Normalized cross-reference connecting a source entity to a target entity."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(description="Unique reference ID: ref:<artifact_id>:<from_id>-><to_id>:<type>")
    artifact_id: str
    from_id: str = Field(description="Entity ID initiating the reference (e.g. instruction, function).")
    to_id: str = Field(description="Target entity ID being referenced.")
    ref_type: ReferenceType
    from_va: int = Field(ge=0, description="Virtual address where the reference occurs.")
    to_va: int = Field(ge=0, description="Target virtual address.")
    from_rva: int = Field(ge=0)
    to_rva: int = Field(ge=0)
    confidence: Confidence = Confidence.CONFIRMED
    evidence_ids: list[str] = Field(default_factory=list)
