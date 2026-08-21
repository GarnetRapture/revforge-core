"""SQLite schema migration and table definitions for RevForge analysis workspaces."""

from __future__ import annotations

import sqlite3

SCHEMA_VERSION = 1

MIGRATION_V1 = """
CREATE TABLE IF NOT EXISTS meta_info (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    format TEXT NOT NULL,
    architecture_json TEXT NOT NULL,
    entry_point INTEGER NOT NULL,
    image_base INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    schema_version TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sections (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    name TEXT NOT NULL,
    va INTEGER NOT NULL,
    rva INTEGER NOT NULL,
    file_offset INTEGER,
    raw_size INTEGER NOT NULL,
    virtual_size INTEGER NOT NULL,
    is_executable INTEGER NOT NULL,
    is_readable INTEGER NOT NULL,
    is_writable INTEGER NOT NULL,
    alignment INTEGER NOT NULL,
    entropy REAL NOT NULL,
    segment_name TEXT
);

CREATE TABLE IF NOT EXISTS symbols (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    name TEXT NOT NULL,
    demangled_name TEXT,
    va INTEGER NOT NULL,
    rva INTEGER NOT NULL,
    size INTEGER NOT NULL,
    is_function INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS imports (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    module_name TEXT NOT NULL,
    symbol_name TEXT NOT NULL,
    ordinal INTEGER,
    iat_va INTEGER,
    iat_rva INTEGER
);

CREATE TABLE IF NOT EXISTS exports (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    name TEXT,
    ordinal INTEGER,
    va INTEGER NOT NULL,
    rva INTEGER NOT NULL,
    forwarder TEXT
);

CREATE TABLE IF NOT EXISTS functions (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    name TEXT NOT NULL,
    entry_va INTEGER NOT NULL,
    entry_rva INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    is_export INTEGER NOT NULL,
    is_import_thunk INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS basic_blocks (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    function_id TEXT NOT NULL,
    start_va INTEGER NOT NULL,
    end_va INTEGER NOT NULL,
    start_rva INTEGER NOT NULL,
    end_rva INTEGER NOT NULL,
    terminator_type TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS instructions (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    function_id TEXT,
    block_id TEXT,
    va INTEGER NOT NULL,
    rva INTEGER NOT NULL,
    file_offset INTEGER,
    size INTEGER NOT NULL,
    mnemonic TEXT NOT NULL,
    op_str TEXT NOT NULL,
    bytes_hex TEXT NOT NULL,
    branch_type TEXT NOT NULL,
    target_va INTEGER,
    is_branch INTEGER NOT NULL,
    is_call INTEGER NOT NULL,
    is_ret INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS strings (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    va INTEGER NOT NULL,
    rva INTEGER NOT NULL,
    file_offset INTEGER,
    text TEXT NOT NULL,
    encoding TEXT NOT NULL,
    length INTEGER NOT NULL,
    section_name TEXT,
    confidence TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS references_tbl (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    ref_type TEXT NOT NULL,
    from_va INTEGER NOT NULL,
    to_va INTEGER NOT NULL,
    from_rva INTEGER NOT NULL,
    to_rva INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    description TEXT NOT NULL,
    source TEXT NOT NULL,
    file_offset INTEGER,
    raw_bytes TEXT
);

CREATE TABLE IF NOT EXISTS claims (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    claim_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    confidence TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS errors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL,
    message TEXT NOT NULL
);

-- Indices for rapid query performance
CREATE INDEX IF NOT EXISTS idx_sections_va ON sections(va);
CREATE INDEX IF NOT EXISTS idx_functions_entry ON functions(entry_va);
CREATE INDEX IF NOT EXISTS idx_instructions_va ON instructions(va);
CREATE INDEX IF NOT EXISTS idx_instructions_func ON instructions(function_id);
CREATE INDEX IF NOT EXISTS idx_strings_va ON strings(va);
CREATE INDEX IF NOT EXISTS idx_strings_text ON strings(text);
CREATE INDEX IF NOT EXISTS idx_refs_from ON references_tbl(from_id);
CREATE INDEX IF NOT EXISTS idx_refs_to ON references_tbl(to_id);
CREATE INDEX IF NOT EXISTS idx_refs_type ON references_tbl(ref_type);
"""


def apply_migrations(conn: sqlite3.Connection) -> None:
    """Apply schema migrations to ensure database is at latest version."""
    cursor = conn.cursor()
    cursor.executescript(MIGRATION_V1)
    cursor.execute("INSERT OR REPLACE INTO meta_info (key, value) VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    conn.commit()
