"""Streaming JSONL store for individual IR entity collections."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

from revforge_core.ir.models import (
    AnalysisRun,
)
from revforge_core.ir.serialization import write_jsonl


class JSONLStore:
    """Handles partitioned streaming JSONL storage within a workspace directory."""

    @staticmethod
    def save_analysis_run(workspace_dir: Path | str, run: AnalysisRun) -> Dict[str, int]:
        """Write all entity sets into respective .jsonl files in workspace_dir."""
        dest = Path(workspace_dir)
        dest.mkdir(parents=True, exist_ok=True)
        counts: Dict[str, int] = {}

        counts["artifacts"] = write_jsonl(dest / "artifacts.jsonl", [run.artifact])
        counts["sections"] = write_jsonl(dest / "sections.jsonl", run.sections)
        counts["segments"] = write_jsonl(dest / "segments.jsonl", run.segments)
        counts["symbols"] = write_jsonl(dest / "symbols.jsonl", run.symbols)
        counts["imports"] = write_jsonl(dest / "imports.jsonl", run.imports)
        counts["exports"] = write_jsonl(dest / "exports.jsonl", run.exports)
        counts["relocations"] = write_jsonl(dest / "relocations.jsonl", run.relocations)

        counts["functions"] = write_jsonl(dest / "functions.jsonl", run.functions.values())
        counts["basic_blocks"] = write_jsonl(dest / "basic_blocks.jsonl", run.basic_blocks.values())
        counts["instructions"] = write_jsonl(dest / "instructions.jsonl", run.instructions.values())
        counts["strings"] = write_jsonl(dest / "strings.jsonl", run.strings.values())
        counts["references"] = write_jsonl(dest / "references.jsonl", run.references.values())
        counts["data_objects"] = write_jsonl(dest / "data_objects.jsonl", run.data_objects.values())

        counts["claims"] = write_jsonl(dest / "claims.jsonl", run.claims)

        # Write manifest.json
        manifest_path = dest / "manifest.json"
        manifest_path.write_text(run.model_dump_json(indent=2), encoding="utf-8")

        return counts
