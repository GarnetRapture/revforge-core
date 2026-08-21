"""RevForge Core SDK Cross-Reference (XREF) Inspection Routines."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterator

from revforge_core.ir.references import ReferenceType
from revforge_core.sdk.session import BADADDR, AnalysisSession


class CodeXrefType(Enum):
    CALL_FAR = 16
    CALL_NEAR = 17
    JUMP_FAR = 18
    JUMP_NEAR = 19
    ORDINARY_FLOW = 21


class DataXrefType(Enum):
    OFFSET = 1
    WRITE = 2
    READ = 3
    TEXT = 4
    INFORMATIONAL = 5


@dataclass
class XrefRecord:
    """Represents a single directional reference between instructions and entities."""

    to_ea: int = BADADDR
    from_ea: int = BADADDR
    is_code: bool = True
    ref_type_name: str = "CALL"
    raw_type: int = 17


def get_xrefs_to(to_ea: int) -> Iterator[XrefRecord]:
    """Iterate over all cross references pointing to to_ea."""
    session = AnalysisSession.get()
    if not session.run:
        return

    for ref in session.run.references.values():
        if ref.to_va == to_ea:
            is_code = ref.ref_type in (ReferenceType.CALL, ReferenceType.JUMP)
            raw_type = (
                CodeXrefType.CALL_NEAR.value
                if ref.ref_type == ReferenceType.CALL
                else (
                    CodeXrefType.JUMP_NEAR.value
                    if ref.ref_type == ReferenceType.JUMP
                    else DataXrefType.READ.value
                )
            )
            yield XrefRecord(
                to_ea=ref.to_va,
                from_ea=ref.from_va,
                is_code=is_code,
                ref_type_name=ref.ref_type.value.upper(),
                raw_type=raw_type,
            )


def get_xrefs_from(from_ea: int) -> Iterator[XrefRecord]:
    """Iterate over all cross references originating from from_ea."""
    session = AnalysisSession.get()
    if not session.run:
        return

    for ref in session.run.references.values():
        if ref.from_va == from_ea:
            is_code = ref.ref_type in (ReferenceType.CALL, ReferenceType.JUMP)
            raw_type = (
                CodeXrefType.CALL_NEAR.value
                if ref.ref_type == ReferenceType.CALL
                else (
                    CodeXrefType.JUMP_NEAR.value
                    if ref.ref_type == ReferenceType.JUMP
                    else DataXrefType.READ.value
                )
            )
            yield XrefRecord(
                to_ea=ref.to_va,
                from_ea=ref.from_va,
                is_code=is_code,
                ref_type_name=ref.ref_type.value.upper(),
                raw_type=raw_type,
            )


def get_first_code_xref_to(to_ea: int) -> int:
    """Return the source address of the first code reference pointing to to_ea."""
    for xref in get_xrefs_to(to_ea):
        if xref.is_code:
            return xref.from_ea
    return BADADDR


def get_first_data_xref_to(to_ea: int) -> int:
    """Return the source address of the first data reference accessing to_ea."""
    for xref in get_xrefs_to(to_ea):
        if not xref.is_code:
            return xref.from_ea
    return BADADDR
