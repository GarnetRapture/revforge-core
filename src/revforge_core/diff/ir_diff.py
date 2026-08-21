"""Semantic Intermediate Representation diffing engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from revforge_core.ir.models import AnalysisRun, FunctionIR


@dataclass
class FunctionDiff:
    name: str
    status: str  # "added", "removed", "modified", "identical"
    old_size: int = 0
    new_size: int = 0
    old_blocks_count: int = 0
    new_blocks_count: int = 0
    size_delta: int = 0


@dataclass
class IRDiffResult:
    added_functions: List[FunctionDiff] = field(default_factory=list)
    removed_functions: List[FunctionDiff] = field(default_factory=list)
    modified_functions: List[FunctionDiff] = field(default_factory=list)
    added_strings: List[str] = field(default_factory=list)
    removed_strings: List[str] = field(default_factory=list)
    added_imports: List[str] = field(default_factory=list)
    removed_imports: List[str] = field(default_factory=list)


class IRDiffEngine:
    """Computes high-level structural diffs between two AnalysisRun models."""

    @staticmethod
    def diff(old_run: AnalysisRun, new_run: AnalysisRun) -> IRDiffResult:
        result = IRDiffResult()

        # 1. Functions Diff by Name or Entry RVA
        old_funcs_by_name: Dict[str, FunctionIR] = {f.name: f for f in old_run.functions.values()}
        new_funcs_by_name: Dict[str, FunctionIR] = {f.name: f for f in new_run.functions.values()}

        all_names = set(old_funcs_by_name.keys()) | set(new_funcs_by_name.keys())

        for name in all_names:
            if name not in old_funcs_by_name:
                new_f = new_funcs_by_name[name]
                result.added_functions.append(
                    FunctionDiff(
                        name=name,
                        status="added",
                        new_size=new_f.size_bytes,
                        new_blocks_count=len(new_f.basic_block_ids),
                    )
                )
            elif name not in new_funcs_by_name:
                old_f = old_funcs_by_name[name]
                result.removed_functions.append(
                    FunctionDiff(
                        name=name,
                        status="removed",
                        old_size=old_f.size_bytes,
                        old_blocks_count=len(old_f.basic_block_ids),
                    )
                )
            else:
                old_f = old_funcs_by_name[name]
                new_f = new_funcs_by_name[name]
                if (
                    old_f.size_bytes != new_f.size_bytes
                    or len(old_f.basic_block_ids) != len(new_f.basic_block_ids)
                ):
                    result.modified_functions.append(
                        FunctionDiff(
                            name=name,
                            status="modified",
                            old_size=old_f.size_bytes,
                            new_size=new_f.size_bytes,
                            old_blocks_count=len(old_f.basic_block_ids),
                            new_blocks_count=len(new_f.basic_block_ids),
                            size_delta=new_f.size_bytes - old_f.size_bytes,
                        )
                    )

        # 2. Strings Diff
        old_strings = {s.text for s in old_run.strings.values()}
        new_strings = {s.text for s in new_run.strings.values()}
        result.added_strings = sorted(list(new_strings - old_strings))
        result.removed_strings = sorted(list(old_strings - new_strings))

        # 3. Imports Diff
        old_imports = {f"{i.module_name}:{i.symbol_name}" for i in old_run.imports}
        new_imports = {f"{i.module_name}:{i.symbol_name}" for i in new_run.imports}
        result.added_imports = sorted(list(new_imports - old_imports))
        result.removed_imports = sorted(list(old_imports - new_imports))

        return result
