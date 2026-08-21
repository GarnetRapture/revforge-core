"""C language pseudocode text emitter from structured AST."""

from __future__ import annotations

from typing import List, Set

from revforge_core.decompiler.microcode import MicroFunction, MicroInsn, MicroOp
from revforge_core.decompiler.structurer import (
    ASTNode,
    BlockStatement,
    ExprStatement,
    IfStatement,
    ReturnStatement,
    WhileStatement,
)


class CPseudocodeEmitter:
    """Emits clean, formatted C-like pseudocode from structured AST representation."""

    def __init__(self, func: MicroFunction, ast_root: BlockStatement):
        self.func = func
        self.ast_root = ast_root
        self.indent_level = 0
        self.lines: List[str] = []

    def emit(self) -> str:
        """Generate formatted C source code representation."""
        self.lines.clear()
        self.indent_level = 0

        # Function header
        self._append_line(f"// Decompiled by RevForge Core at VA 0x{self.func.entry_va:X}")
        self._append_line(f"uint64_t {self.func.name}(void)")
        self._append_line("{")
        self.indent_level += 1

        # Local variable declarations
        var_names = self._collect_variables()
        if var_names:
            self._append_line(f"int64_t {', '.join(sorted(var_names))};")
            self._append_line("")

        # Function body
        self._emit_block(self.ast_root)

        self.indent_level -= 1
        self._append_line("}")
        return "\n".join(self.lines)

    def _emit_block(self, block: BlockStatement) -> None:
        for stmt in block.statements:
            self._emit_node(stmt)

    def _emit_node(self, node: ASTNode) -> None:
        if isinstance(node, ExprStatement):
            self._append_line(f"{self._format_insn(node.insn)};")
        elif isinstance(node, ReturnStatement):
            if node.insn.src1:
                self._append_line(f"return {node.insn.src1};")
            else:
                self._append_line("return;")
        elif isinstance(node, IfStatement):
            cond_str = node.condition.src1.name if node.condition.src1 else "cond"
            self._append_line(f"if ({cond_str}) {{")
            self.indent_level += 1
            self._emit_block(node.then_body)
            self.indent_level -= 1
            if node.else_body and node.else_body.statements:
                self._append_line("} else {")
                self.indent_level += 1
                self._emit_block(node.else_body)
                self.indent_level -= 1
            self._append_line("}")
        elif isinstance(node, WhileStatement):
            self._append_line("while (1) {")
            self.indent_level += 1
            self._emit_block(node.body)
            self.indent_level -= 1
            self._append_line("}")

    def _format_insn(self, insn: MicroInsn) -> str:
        if insn.op == MicroOp.ASSIGN:
            return f"{insn.dst} = {insn.src1}"
        elif insn.op in (
            MicroOp.ADD, MicroOp.SUB, MicroOp.MUL, MicroOp.DIV,
            MicroOp.MOD, MicroOp.AND, MicroOp.OR, MicroOp.XOR,
            MicroOp.SHL, MicroOp.SHR,
        ):
            op_sym = {
                MicroOp.ADD: "+", MicroOp.SUB: "-", MicroOp.MUL: "*", MicroOp.DIV: "/",
                MicroOp.MOD: "%", MicroOp.AND: "&", MicroOp.OR: "|", MicroOp.XOR: "^",
                MicroOp.SHL: "<<", MicroOp.SHR: ">>",
            }[insn.op]
            return f"{insn.dst} = {insn.src1} {op_sym} {insn.src2}"
        elif insn.op == MicroOp.LOAD:
            return f"{insn.dst} = *({insn.src1})"
        elif insn.op == MicroOp.STORE:
            return f"*({insn.dst}) = {insn.src1}"
        elif insn.op == MicroOp.CALL:
            return f"{insn.dst} = {insn.src1}()" if insn.dst else f"{insn.src1}()"
        return str(insn)

    def _collect_variables(self) -> Set[str]:
        vars_found: Set[str] = set()
        for block in self.func.blocks.values():
            for insn in block.instructions:
                if insn.dst and not insn.dst.is_constant and not insn.dst.is_memory:
                    vars_found.add(insn.dst.name)
                if insn.src1 and not insn.src1.is_constant and not insn.src1.is_memory:
                    vars_found.add(insn.src1.name)
                if insn.src2 and not insn.src2.is_constant and not insn.src2.is_memory:
                    vars_found.add(insn.src2.name)
        return vars_found

    def _append_line(self, text: str) -> None:
        if not text:
            self.lines.append("")
        else:
            indent = "    " * self.indent_level
            self.lines.append(f"{indent}{text}")
