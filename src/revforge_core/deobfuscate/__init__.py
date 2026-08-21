"""Control-flow deobfuscation, flattening recovery, and opaque predicate elimination."""

from revforge_core.deobfuscate.flattening import ControlFlowDeflattener, DeflatResult
from revforge_core.deobfuscate.opaque import OpaquePredicateRemover
from revforge_core.deobfuscate.patterns import InstructionSimplifier

__all__ = [
    "ControlFlowDeflattener",
    "DeflatResult",
    "InstructionSimplifier",
    "OpaquePredicateRemover",
]
