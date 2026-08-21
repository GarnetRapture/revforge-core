"""Analysis run summary metrics and statistics generation."""

from __future__ import annotations

from typing import Any, Dict

from revforge_core.ir.models import AnalysisRun


def generate_summary(run: AnalysisRun) -> Dict[str, Any]:
    """Generate concise structured statistics from an AnalysisRun."""
    exec_sections = [s for s in run.sections if s.is_executable]
    return {
        "artifact": {
            "id": run.artifact.id,
            "sha256": run.artifact.sha256,
            "size_bytes": run.artifact.size,
            "path": run.artifact.path,
        },
        "format": run.format.value,
        "architecture": {
            "family": run.architecture.family.value,
            "bits": run.architecture.bits,
            "endianness": run.architecture.endianness.value,
            "instruction_set": run.architecture.instruction_set.value,
        },
        "entry_point": hex(run.entry_point),
        "image_base": hex(run.image_base),
        "statistics": {
            "sections_total": len(run.sections),
            "executable_sections": len(exec_sections),
            "symbols": len(run.symbols),
            "imports": len(run.imports),
            "exports": len(run.exports),
            "functions": len(run.functions),
            "basic_blocks": len(run.basic_blocks),
            "instructions": len(run.instructions),
            "strings": len(run.strings),
            "references": len(run.references),
        },
        "evidence_count": len(run.evidence),
        "errors_count": len(run.errors),
    }
