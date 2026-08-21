"""High-level workspace validation suite."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from revforge_core.core.workspace import Workspace
from revforge_core.verify.consistency import ConsistencyValidator


@dataclass
class ValidationResult:
    is_valid: bool
    warnings: List[str]
    entities_count: dict[str, int]


class WorkspaceValidator:
    """Validates complete workspace integrity."""

    def __init__(self, workspace: Workspace):
        self.workspace = workspace

    def validate(self) -> ValidationResult:
        run = self.workspace.run
        if run is None:
            return ValidationResult(is_valid=False, warnings=["Workspace run is missing"], entities_count={})

        validator = ConsistencyValidator(run)
        warnings = validator.validate()

        counts = {
            "sections": len(run.sections),
            "functions": len(run.functions),
            "basic_blocks": len(run.basic_blocks),
            "instructions": len(run.instructions),
            "strings": len(run.strings),
            "references": len(run.references),
        }

        # Warning threshold: presence of critical violations
        is_valid = len([w for w in warnings if "missing" in w or "inversion" in w]) == 0

        return ValidationResult(is_valid=is_valid, warnings=warnings, entities_count=counts)
