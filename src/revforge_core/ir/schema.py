"""JSON schema generation for Canonical IR."""

from __future__ import annotations

from typing import Any, Dict

from revforge_core.ir.models import (
    AnalysisRun,
    ArtifactIR,
    BasicBlockIR,
    ClaimIR,
    DataObjectIR,
    ExportIR,
    FunctionIR,
    ImportIR,
    InstructionIR,
    RelocationIR,
    SectionIR,
    SegmentIR,
    StringEntityIR,
    SymbolIR,
)
from revforge_core.ir.references import ReferenceIR


def get_ir_schema() -> Dict[str, Any]:
    """Return JSON schema definitions for all IR entities."""
    return {
        "AnalysisRun": AnalysisRun.model_json_schema(),
        "Artifact": ArtifactIR.model_json_schema(),
        "Section": SectionIR.model_json_schema(),
        "Segment": SegmentIR.model_json_schema(),
        "Symbol": SymbolIR.model_json_schema(),
        "Import": ImportIR.model_json_schema(),
        "Export": ExportIR.model_json_schema(),
        "Relocation": RelocationIR.model_json_schema(),
        "Function": FunctionIR.model_json_schema(),
        "BasicBlock": BasicBlockIR.model_json_schema(),
        "Instruction": InstructionIR.model_json_schema(),
        "DataObject": DataObjectIR.model_json_schema(),
        "StringEntity": StringEntityIR.model_json_schema(),
        "Reference": ReferenceIR.model_json_schema(),
        "Claim": ClaimIR.model_json_schema(),
    }
