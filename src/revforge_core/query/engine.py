"""Query engine executing selectors and graph queries over IR workspaces."""

from __future__ import annotations

from typing import Any, Dict, Optional

from revforge_core.core.workspace import Workspace
from revforge_core.ir.models import AnalysisRun
from revforge_core.query.graph import EntityGraph
from revforge_core.query.selectors import QueryOperator, TargetEntity, parse_query


class QueryEngine:
    """Evaluates query expressions against an open workspace."""

    def __init__(self, workspace: Workspace):
        self.workspace = workspace
        self.run: AnalysisRun = workspace.run  # type: ignore
        self.graph = EntityGraph(self.run)

    def execute(self, query_str: str) -> Dict[str, Any]:
        """Execute a query statement and return matching results."""
        selector = parse_query(query_str)

        # 1. Path between two entities
        if selector.target == TargetEntity.PATH:
            path = self.graph.find_shortest_path(
                selector.from_entity or "", selector.to_entity or ""
            )
            return {
                "query": query_str,
                "target": "path",
                "from": selector.from_entity,
                "to": selector.to_entity,
                "path": path,
                "found": path is not None,
            }

        # 2. Functions referencing string contains "..."
        if selector.target == TargetEntity.FUNCTIONS and selector.operator == QueryOperator.REFERENCING_STRING:
            sub = selector.argument or ""
            matching_strings = [s for s in self.run.strings.values() if sub.lower() in s.text.lower()]
            matching_string_ids = {s.id for s in matching_strings}

            # Find all references to these string IDs
            referencing_insn_ids = set()
            for ref in self.run.references.values():
                if ref.to_id in matching_string_ids:
                    referencing_insn_ids.add(ref.from_id)

            # Find functions containing these instructions
            matching_funcs = []
            for func in self.run.functions.values():
                has_ref = False
                for b_id in func.basic_block_ids:
                    block = self.run.basic_blocks.get(b_id)
                    if block and any(i_id in referencing_insn_ids for i_id in block.instruction_ids):
                        has_ref = True
                        break
                if has_ref:
                    matching_funcs.append(func.model_dump())

            return {
                "query": query_str,
                "target": "functions",
                "count": len(matching_funcs),
                "results": matching_funcs,
            }

        # 3. Functions calling import "..."
        if selector.target == TargetEntity.FUNCTIONS and selector.operator == QueryOperator.CALLING_IMPORT:
            imp_name = (selector.argument or "").lower()
            matching_imports = [
                i for i in self.run.imports if imp_name in i.symbol_name.lower() or imp_name in i.module_name.lower()
            ]
            matching_import_ids = {i.id for i in matching_imports}

            referencing_insn_ids = {
                ref.from_id for ref in self.run.references.values() if ref.to_id in matching_import_ids
            }

            matching_funcs = []
            for func in self.run.functions.values():
                has_ref = False
                for b_id in func.basic_block_ids:
                    block = self.run.basic_blocks.get(b_id)
                    if block and any(i_id in referencing_insn_ids for i_id in block.instruction_ids):
                        has_ref = True
                        break
                if has_ref:
                    matching_funcs.append(func.model_dump())

            return {
                "query": query_str,
                "target": "functions",
                "count": len(matching_funcs),
                "results": matching_funcs,
            }

        # 4. Strings contains "..."
        if selector.target == TargetEntity.STRINGS and selector.operator == QueryOperator.CONTAINS:
            sub = (selector.argument or "").lower()
            matched = [s.model_dump() for s in self.run.strings.values() if sub in s.text.lower()]
            return {
                "query": query_str,
                "target": "strings",
                "count": len(matched),
                "results": matched,
            }

        # 5. General collections (functions, strings, imports, exports, sections)
        if selector.target == TargetEntity.FUNCTIONS:
            return {
                "query": query_str,
                "target": "functions",
                "count": len(self.run.functions),
                "results": [f.model_dump() for f in self.run.functions.values()],
            }
        elif selector.target == TargetEntity.STRINGS:
            return {
                "query": query_str,
                "target": "strings",
                "count": len(self.run.strings),
                "results": [s.model_dump() for s in self.run.strings.values()],
            }
        elif selector.target == TargetEntity.IMPORTS:
            return {
                "query": query_str,
                "target": "imports",
                "count": len(self.run.imports),
                "results": [i.model_dump() for i in self.run.imports],
            }
        elif selector.target == TargetEntity.EXPORTS:
            return {
                "query": query_str,
                "target": "exports",
                "count": len(self.run.exports),
                "results": [e.model_dump() for e in self.run.exports],
            }
        elif selector.target == TargetEntity.SECTIONS:
            return {
                "query": query_str,
                "target": "sections",
                "count": len(self.run.sections),
                "results": [s.model_dump() for s in self.run.sections],
            }

        return {"query": query_str, "count": 0, "results": []}

    def inspect_entity(self, entity_id: str, with_evidence: bool = True) -> Optional[Dict[str, Any]]:
        """Inspect a specific entity by its canonical ID."""
        # Check functions
        if entity_id in self.run.functions:
            func = self.run.functions[entity_id]
            data = func.model_dump()
            data["blocks"] = [
                self.run.basic_blocks[b].model_dump() for b in func.basic_block_ids if b in self.run.basic_blocks
            ]
            if with_evidence:
                data["evidence"] = [e.model_dump() for e in self.run.evidence]
            return data

        # Check strings
        if entity_id in self.run.strings:
            return self.run.strings[entity_id].model_dump()

        # Check basic blocks
        if entity_id in self.run.basic_blocks:
            return self.run.basic_blocks[entity_id].model_dump()

        # Check instructions
        if entity_id in self.run.instructions:
            return self.run.instructions[entity_id].model_dump()

        return None
