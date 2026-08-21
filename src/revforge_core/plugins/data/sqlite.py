"""SQLite Database file analyzer plugin."""

from __future__ import annotations

import sqlite3
from typing import Set

from revforge_core.binary.image import Artifact
from revforge_core.core.capabilities import AnalysisContext, Capability, PluginResult, PluginStatus

_SQLITE_MAGIC = b"SQLite format 3\x00"


class SQLiteDataPlugin:
    """Detects and inspects standalone SQLite database files."""

    plugin_id = "revforge.data.sqlite"
    version = "1.0.0"

    def probe(self, artifact: Artifact, header: bytes) -> bool:
        return header.startswith(_SQLITE_MAGIC)

    def capabilities(self) -> Set[Capability]:
        return {Capability.STRINGS_EXTRACTED, Capability.SYMBOLS_EXTRACTED}

    def requires(self) -> Set[Capability]:
        return {Capability.FILE_IDENTIFIED}

    def analyze(self, context: AnalysisContext) -> PluginResult:
        try:
            conn = sqlite3.connect(f"file:{context.artifact.path}?mode=ro", uri=True)
            cursor = conn.cursor()
            rows = cursor.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE type IN ('table', 'index', 'view')"
            ).fetchall()

            tables = []
            for r_type, name, tbl_name, sql in rows:
                if not name.startswith("sqlite_"):
                    tables.append({"type": r_type, "name": name, "sql": sql})

            conn.close()

            context.metadata["sqlite_database"] = {
                "tables_count": len([t for t in tables if t["type"] == "table"]),
                "entities": tables,
            }

            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.SUCCESS,
                provided_capabilities=self.capabilities(),
                message=f"SQLite database parsed: {len(tables)} tables/indexes found",
            )
        except Exception as e:
            return PluginResult(
                plugin_id=self.plugin_id,
                status=PluginStatus.FAILED,
                error=str(e),
            )
