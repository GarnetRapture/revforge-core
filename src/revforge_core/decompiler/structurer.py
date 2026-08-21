"""AST Control Flow Structuring for loops, conditions, and sequential blocks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from revforge_core.decompiler.microcode import MicroBlock, MicroFunction, MicroInsn, MicroOp


class ASTNode:
    """Base class for all high-level Abstract Syntax Tree nodes."""


@dataclass
class ExprStatement(ASTNode):
    insn: MicroInsn


@dataclass
class ReturnStatement(ASTNode):
    insn: MicroInsn


@dataclass
class BlockStatement(ASTNode):
    statements: List[ASTNode] = field(default_factory=list)


@dataclass
class IfStatement(ASTNode):
    condition: MicroInsn
    then_body: BlockStatement
    else_body: Optional[BlockStatement] = None


@dataclass
class WhileStatement(ASTNode):
    condition: Optional[MicroInsn]
    body: BlockStatement


class ControlFlowStructurer:
    """Transforms MicroBlock control flow graphs into structured AST representations."""

    def __init__(self, func: MicroFunction):
        self.func = func
        self.visited_blocks: Set[str] = set()

    def structure(self) -> BlockStatement:
        """Structure all basic blocks starting from function entry block."""
        if not self.func.blocks:
            return BlockStatement()

        entry_id = next(iter(self.func.blocks.keys()))
        root = BlockStatement()
        self._structure_block(entry_id, root)
        return root

    def _structure_block(self, b_id: str, parent: BlockStatement) -> None:
        if b_id in self.visited_blocks or b_id not in self.func.blocks:
            return
        self.visited_blocks.add(b_id)

        block = self.func.blocks[b_id]

        # Process linear statements in current block
        for insn in block.instructions:
            if insn.op == MicroOp.RET:
                parent.statements.append(ReturnStatement(insn))
                return
            elif insn.op not in (MicroOp.JUMP, MicroOp.CBRANCH, MicroOp.PHI, MicroOp.NOP):
                parent.statements.append(ExprStatement(insn))

        # Check for branching
        succs = list(block.successors)
        if len(succs) == 1:
            # Direct sequential flow
            succ_id = succs[0]
            if succ_id in self.visited_blocks:
                # Back-edge (Loop detected)
                loop_node = WhileStatement(condition=None, body=BlockStatement())
                parent.statements.append(loop_node)
            else:
                self._structure_block(succ_id, parent)

        elif len(succs) >= 2:
            # Conditional Branch (If-Else)
            cbranch_insn = next((i for i in reversed(block.instructions) if i.op == MicroOp.CBRANCH), None)
            then_id = succs[0]
            else_id = succs[1]

            then_block_ast = BlockStatement()
            else_block_ast = BlockStatement()

            self._structure_block(then_id, then_block_ast)
            self._structure_block(else_id, else_block_ast)

            if_node = IfStatement(
                condition=cbranch_insn or MicroInsn(op=MicroOp.CBRANCH),
                then_body=then_block_ast,
                else_body=else_block_ast if else_block_ast.statements else None,
            )
            parent.statements.append(if_node)
