# RevForge Core

**AI-Ready Universal Reverse Engineering Platform & Binary Intelligence Engine**

RevForge Core is a high-precision, multi-architecture reverse engineering framework designed for both human analysts and automated AI agents. It ingests arbitrary binary artifacts, determines executable containers and machine architectures, performs deterministic recursive descent disassembly and CFG recovery, extracts typed cross-references, and unifies all findings into a strongly typed Canonical Intermediate Representation (IR) backed by SQLite, JSONL streams, and an interactive TUI.

---

## Key Features

- **Multi-Format & Multi-Arch**:
  - PE (x86, x64, ARM64)
  - ELF (x86, x64, ARM, ARM64)
  - Mach-O (x64, ARM64, Fat Universals)
  - Android APK/DEX, .NET BSJB CLR, Java Class bytecode
- **Deterministic Canonical IR**:
  - Fully normalized Pydantic schemas for Artifacts, Sections, Segments, Symbols, Imports, Exports, Relocations, Functions, Basic Blocks, Instructions, Strings, and References.
  - Deterministic ID generator (`artifact:sha256`, `function:artifact:rva`, `ref:from->to:type`).
- **Precision Function & CFG Recovery**:
  - Multi-seed recursive descent disassembler with linear sweep gap closure.
  - Basic block branch classification (direct/indirect jumps, conditional branches, returns, call fall-throughs).
- **Typed Cross-Reference (XREF) Graph Engine**:
  - Code references (`CALL`, `JUMP`), Data references (`DATA_READ`, `DATA_WRITE`), String references (`STRING_REF`), Import/Export references (`IMPORT_REF`, `EXPORT_REF`).
  - Bidirectional xref indexing (`xrefs_to`, `xrefs_from`).
  - ARM64 ADRP+LDR/ADD register tracking and x86_64 RIP-relative translation.
- **Native Microcode SSA & C Pseudocode Decompiler**:
  - Instruction-to-Microcode IR translation, Static Single Assignment (SSA) form with Phi-node insertion.
  - SSA optimization passes: Constant Propagation, Constant Folding, Copy Propagation, and Dead Code Elimination (DCE).
  - High-level control flow structuring (if-else, while loops, sequential blocks) and clean C pseudocode generation.
- **Cryptographic Primitive Detection & Auto-Decryption**:
  - Scanning for standard crypto constants (AES S-Box, SHA-256 K, MD5 T, TEA Delta, CRC32).
  - Automated single-byte and multi-byte repeating XOR brute-force with Known Plaintext Attack (KPA) and ASCII scoring.
  - Built-in RC4, ROR/ROL bit-rotation stream decryptors.
- **Dynamic Emulation & OEP Unpacking Engine**:
  - Virtual 64-bit/32-bit CPU emulator with register files, stack, and page memory.
  - Instruction-level interpreter executing x86/x64 decryption loops.
  - W^X violation monitoring (Write-then-Execute detection) and Tail-Jump Original Entry Point (OEP) discovery.
- **Control Flow Deobfuscation**:
  - Control Flow Flattening (CFF) dispatcher identification, state-variable transition mapping, and direct CFG edge restoration.
  - Opaque predicate invariant simplification and dead bogus branch pruning.
  - Instruction substitution normalization.
- **Dual Persistence Workspace**:
  - High-performance SQLite database (`analysis.sqlite3`) for fast indexing and relational queries.
  - Chunked JSONL stream exports for streaming AI agent ingestion and big data analysis.
- **High-Level Scripting SDK (`revforge_core.sdk`)**:
  - High-level reversing SDK API: `open_database`, `Functions()`, `Segments()`, `Strings()`, `Names()`, `get_byte()`, `get_dword()`, `FlowChart()`, `XrefsTo()`, `XrefsFrom()`, `decompile()`.

- **Query & Graph Engine**:
  - Domain-specific selector queries (`functions referencing string contains "key"`, `calls import "CreateFile"`).
  - Directed entity graph with shortest path BFS search.
- **Diff & Semantic Verification**:
  - Byte-level and IR-level binary semantic comparison.
  - Workspace structural consistency validator.
- **Interactive Visualization & TUI**:
  - Textual-based terminal workspace browser (`revforge tui`).
  - Standalone dark-mode HTML report generator with SVG metrics.

---

## Quick Start & Installation

Ensure you have Python 3.10+ and `uv` installed:

```powershell
# Clone and sync environment
git clone https://github.com/GarnetRapture/revforge-core.git
cd revforge-core
uv sync
```

---

## CLI Usage

RevForge CLI exposes 12 subcommands:

### 1. Identify Binary Format & Architecture
```powershell
uv run revforge identify target_binary.exe
```

### 2. Full Binary Analysis & Workspace Creation
```powershell
uv run revforge analyze target_binary.exe --out .revforge/workspace_name
```

### 3. Verify Workspace Integrity
```powershell
uv run revforge verify .revforge/workspace_name
```

### 4. Query Entities with DSL
```powershell
uv run revforge query .revforge/workspace_name "functions"
uv run revforge query .revforge/workspace_name "strings containing 'admin'"
```

### 5. Inspect Functions, Strings, and XREFs
```powershell
# List strings
uv run revforge strings .revforge/workspace_name --limit 20

# List functions
uv run revforge functions .revforge/workspace_name

# Query typed cross-references
uv run revforge xrefs .revforge/workspace_name --address 0x140001000
```

### 6. Binary Semantic Diff
```powershell
uv run revforge diff .revforge/v1 .revforge/v2
```

### 7. Export JSONL Streams & Reports
```powershell
uv run revforge export .revforge/workspace_name --format jsonl --out exported_dir/
uv run revforge export .revforge/workspace_name --format html --out report.html
```

### 8. Native C Pseudocode Decompilation
```powershell
# Decompile function at entry address
uv run revforge decompile .revforge/workspace_name --address 0x140001000

# Decompile function by symbol name
uv run revforge decompile .revforge/workspace_name --name main
```

### 9. Cryptographic Primitive & Stream Decryption Scan
```powershell
uv run revforge decrypt target_binary.exe
```

### 10. Dynamic Unpacking & OEP Discovery
```powershell
uv run revforge unpack packed_sample.exe --out unpacked_dump.bin
```

### 11. Interactive Terminal UI (TUI)
```powershell
uv run revforge tui .revforge/workspace_name
```

---

## High-Level Scripting SDK

RevForge provides a high-level SDK (`revforge_core.sdk`) for script-driven binary reverse engineering:

```python
from revforge_core.sdk import (
    open_database,
    Functions,
    get_function,
    get_function_name,
    get_byte,
    get_dword,
    FlowChart,
    Strings,
    XrefsTo,
    decompile,
)

# Open and analyze binary database
session = open_database("tests/fixtures/pe_x86_64/sample.exe")

# Decompile function at entry point
for ea in Functions():
    c_source = decompile(ea)
    print(f"=== Decompiled Function at 0x{ea:X} ===")
    print(c_source)
    break

# Iterate all recovered functions
for ea in Functions():
    name = get_function_name(ea)

    fn = get_function(ea)
    print(f"[Function] 0x{ea:X}: {name} (size: {fn.size_bytes} bytes)")
    
    # Inspect control flow graph
    fc = FlowChart(fn)
    for block in fc:
        print(f"  [Block] 0x{block.start_ea:X} - 0x{block.end_ea:X} (preds: {len(block.preds)}, succs: {len(block.succs)})")

# Iterate all strings
for s in Strings():
    print(f"[String] 0x{s.ea:X}: {s.text}")

# Query cross-references
for xref in XrefsTo(0x140001000):
    print(f"[XREF TO] From: 0x{xref.frm:X} ({xref.type_name})")
```

---

## Testing & Quality Assurance

Run the comprehensive test suite and static analysis:

```powershell
# Run pytest test suite
uv run python -m pytest -v

# Run static linter
uv run ruff check .
```

---

## License

RevForge Core is licensed under the Apache License 2.0.
