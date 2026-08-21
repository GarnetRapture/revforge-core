"""High-performance SQLite storage backend for analysis workspaces."""

from __future__ import annotations

from pathlib import Path
import sqlite3
from typing import List, Optional

from revforge_core.core.confidence import Confidence
from revforge_core.ir.models import (
    AnalysisRun,
    FunctionIR,
    StringEntityIR,
)
from revforge_core.ir.references import ReferenceIR, ReferenceType
from revforge_core.storage.migrations import apply_migrations


class SQLiteStore:
    """Manages SQLite database transactions and structured entity querying."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        apply_migrations(self.conn)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def save_analysis_run(self, run: AnalysisRun) -> None:
        """Batch-insert all IR entities within a single transaction."""
        cursor = self.conn.cursor()
        art_id = run.artifact.id

        # 1. Artifact & Run
        cursor.execute(
            "INSERT OR REPLACE INTO artifacts (id, sha256, size, path, created_at) VALUES (?, ?, ?, ?, ?)",
            (run.artifact.id, run.artifact.sha256, run.artifact.size, run.artifact.path, run.artifact.created_at),
        )
        cursor.execute(
            """INSERT OR REPLACE INTO analysis_runs
            (id, artifact_id, format, architecture_json, entry_point, image_base, created_at, schema_version)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                f"run:{art_id}",
                art_id,
                run.format.value,
                run.architecture.model_dump_json(),
                run.entry_point,
                run.image_base,
                run.created_at,
                run.schema_version,
            ),
        )

        # 2. Sections
        section_rows = [
            (
                s.id,
                s.artifact_id,
                s.name,
                s.va,
                s.rva,
                s.file_offset,
                s.raw_size,
                s.virtual_size,
                int(s.is_executable),
                int(s.is_readable),
                int(s.is_writable),
                s.alignment,
                s.entropy,
                s.segment_name,
            )
            for s in run.sections
        ]
        cursor.executemany(
            """INSERT OR REPLACE INTO sections
            (id, artifact_id, name, va, rva, file_offset, raw_size, virtual_size, is_executable, is_readable, is_writable, alignment, entropy, segment_name)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            section_rows,
        )

        # 3. Symbols
        sym_rows = [
            (s.id, s.artifact_id, s.name, s.demangled_name, s.va, s.rva, s.size, int(s.is_function))
            for s in run.symbols
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO symbols (id, artifact_id, name, demangled_name, va, rva, size, is_function) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            sym_rows,
        )

        # 4. Imports & Exports
        imp_rows = [
            (i.id, i.artifact_id, i.module_name, i.symbol_name, i.ordinal, i.iat_va, i.iat_rva)
            for i in run.imports
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO imports (id, artifact_id, module_name, symbol_name, ordinal, iat_va, iat_rva) VALUES (?, ?, ?, ?, ?, ?, ?)",
            imp_rows,
        )

        exp_rows = [
            (e.id, e.artifact_id, e.name, e.ordinal, e.va, e.rva, e.forwarder)
            for e in run.exports
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO exports (id, artifact_id, name, ordinal, va, rva, forwarder) VALUES (?, ?, ?, ?, ?, ?, ?)",
            exp_rows,
        )

        # 5. Functions
        func_rows = [
            (
                f.id,
                f.artifact_id,
                f.name,
                f.entry_va,
                f.entry_rva,
                f.size_bytes,
                f.confidence.value,
                int(f.is_export),
                int(f.is_import_thunk),
            )
            for f in run.functions.values()
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO functions (id, artifact_id, name, entry_va, entry_rva, size_bytes, confidence, is_export, is_import_thunk) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            func_rows,
        )

        # 6. Basic Blocks
        bb_rows = [
            (
                b.id,
                b.artifact_id,
                b.function_id,
                b.start_va,
                b.end_va,
                b.start_rva,
                b.end_rva,
                b.terminator_type.value,
            )
            for b in run.basic_blocks.values()
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO basic_blocks (id, artifact_id, function_id, start_va, end_va, start_rva, end_rva, terminator_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            bb_rows,
        )

        # 7. Instructions
        insn_rows = [
            (
                i.id,
                i.artifact_id,
                i.function_id,
                i.block_id,
                i.va,
                i.rva,
                i.file_offset,
                i.size,
                i.mnemonic,
                i.op_str,
                i.bytes_hex,
                i.branch_type.value,
                i.target_va,
                int(i.is_branch),
                int(i.is_call),
                int(i.is_ret),
            )
            for i in run.instructions.values()
        ]
        cursor.executemany(
            """INSERT OR REPLACE INTO instructions
            (id, artifact_id, function_id, block_id, va, rva, file_offset, size, mnemonic, op_str, bytes_hex, branch_type, target_va, is_branch, is_call, is_ret)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            insn_rows,
        )

        # 8. Strings
        str_rows = [
            (
                s.id,
                s.artifact_id,
                s.va,
                s.rva,
                s.file_offset,
                s.text,
                s.encoding,
                s.length,
                s.section_name,
                s.confidence.value,
            )
            for s in run.strings.values()
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO strings (id, artifact_id, va, rva, file_offset, text, encoding, length, section_name, confidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            str_rows,
        )

        # 9. References
        ref_rows = [
            (
                r.id,
                r.artifact_id,
                r.from_id,
                r.to_id,
                r.ref_type.value,
                r.from_va,
                r.to_va,
                r.from_rva,
                r.to_rva,
            )
            for r in run.references.values()
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO references_tbl (id, artifact_id, from_id, to_id, ref_type, from_va, to_va, from_rva, to_rva) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ref_rows,
        )

        # 10. Evidence & Errors
        ev_rows = [
            (
                f"ev:{art_id}:{idx}",
                art_id,
                e.kind.value,
                e.description,
                e.source,
                e.file_offset,
                e.raw_bytes,
            )
            for idx, e in enumerate(run.evidence)
        ]
        cursor.executemany(
            "INSERT OR REPLACE INTO evidence (id, artifact_id, kind, description, source, file_offset, raw_bytes) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ev_rows,
        )

        err_rows = [(art_id, err) for err in run.errors]
        cursor.executemany("INSERT INTO errors (artifact_id, message) VALUES (?, ?)", err_rows)

        self.conn.commit()

    def get_function_by_va(self, va: int) -> Optional[FunctionIR]:
        """Fetch function located at exact or entry virtual address."""
        row = self.conn.execute("SELECT * FROM functions WHERE entry_va = ?", (va,)).fetchone()
        if not row:
            return None
        return self._row_to_function(row)

    def find_strings_matching(self, substring: str, limit: int = 100) -> List[StringEntityIR]:
        """Query strings matching text pattern."""
        rows = self.conn.execute(
            "SELECT * FROM strings WHERE text LIKE ? LIMIT ?", (f"%{substring}%", limit)
        ).fetchall()
        return [self._row_to_string(r) for r in rows]

    def get_xrefs_to(self, entity_id: str) -> List[ReferenceIR]:
        """Query all references pointing to the given entity ID."""
        rows = self.conn.execute(
            "SELECT * FROM references_tbl WHERE to_id = ?", (entity_id,)
        ).fetchall()
        return [self._row_to_ref(r) for r in rows]

    def get_xrefs_from(self, entity_id: str) -> List[ReferenceIR]:
        """Query all references originating from the given entity ID."""
        rows = self.conn.execute(
            "SELECT * FROM references_tbl WHERE from_id = ?", (entity_id,)
        ).fetchall()
        return [self._row_to_ref(r) for r in rows]

    def _row_to_function(self, row: sqlite3.Row) -> FunctionIR:
        # Fetch block IDs for function
        block_rows = self.conn.execute(
            "SELECT id FROM basic_blocks WHERE function_id = ?", (row["id"],)
        ).fetchall()
        return FunctionIR(
            id=row["id"],
            artifact_id=row["artifact_id"],
            name=row["name"],
            entry_va=row["entry_va"],
            entry_rva=row["entry_rva"],
            size_bytes=row["size_bytes"],
            basic_block_ids=[b["id"] for b in block_rows],
            confidence=Confidence(row["confidence"]),
            is_export=bool(row["is_export"]),
            is_import_thunk=bool(row["is_import_thunk"]),
        )

    def _row_to_string(self, row: sqlite3.Row) -> StringEntityIR:
        return StringEntityIR(
            id=row["id"],
            artifact_id=row["artifact_id"],
            va=row["va"],
            rva=row["rva"],
            file_offset=row["file_offset"],
            text=row["text"],
            encoding=row["encoding"],
            length=row["length"],
            section_name=row["section_name"],
            confidence=Confidence(row["confidence"]),
        )

    def _row_to_ref(self, row: sqlite3.Row) -> ReferenceIR:
        return ReferenceIR(
            id=row["id"],
            artifact_id=row["artifact_id"],
            from_id=row["from_id"],
            to_id=row["to_id"],
            ref_type=ReferenceType(row["ref_type"]),
            from_va=row["from_va"],
            to_va=row["to_va"],
            from_rva=row["from_rva"],
            to_rva=row["to_rva"],
        )
