"""Binary and IR diffing engines."""

from revforge_core.diff.binary_diff import BinaryDiffEngine, BinaryDiffResult
from revforge_core.diff.ir_diff import FunctionDiff, IRDiffEngine, IRDiffResult

__all__ = ["BinaryDiffEngine", "BinaryDiffResult", "FunctionDiff", "IRDiffEngine", "IRDiffResult"]
