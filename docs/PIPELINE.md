# RevForge Analysis Pipeline Specification

The `AnalysisOrchestrator` executes an 8-stage deterministic analysis pipeline over any target binary artifact.

```
 [Target Artifact]
        |
        v
 [Stage 1: Identification & Capability Routing]
        |
        v
 [Stage 2: Memory Space Mapping & Section Classification]
        |
        v
 [Stage 3: Symbol, Import, Export & Relocation Extraction]
        |
        v
 [Stage 4: Seed Collection & Disassembly Initialization]
        |
        v
 [Stage 5: Recursive Descent Function & CFG Recovery]
        |
        v
 [Stage 6: Multi-Encoding String Extraction & Addressing]
        |
        v
 [Stage 7: Typed Cross-Reference (XREF) Graph Generation]
        |
        v
 [Stage 8: Canonical IR Assembly & Dual-Storage Persistence]
        |
        +---> SQLite Database (`analysis.sqlite3`)
        +---> JSONL Stream Dumps (`*.jsonl`)
        +---> Markdown Report (`analysis_report.md`)
        +---> HTML Interactive Report (`report.html`)
```

---

## 1. Pipeline Stages

### Stage 1: Identification & Capability Routing
- Computes SHA-256 and MD5 hashes, verifies file magic bytes against registered plugins (`PE`, `ELF`, `Mach-O`, `DEX`, `.NET`, `Java`, `Unity`, `IL2CPP`).
- Emits structured `Evidence` items documenting header fields and magic offsets.
- Determines the exact `ArchitectureDescriptor` (Machine, InstructionSet, Endianness, Word Size, Capstone Mode).

### Stage 2: Memory Space Mapping & Section Classification
- Builds the `AddressSpace` translating between File Offset, RVA, VA, and Section coordinates.
- Classifies section memory permissions (Read, Write, Execute) based on actual header flags (`MEM_EXECUTE`, `SHF_EXECINSTR`, Mach-O section flags) rather than naming heuristics.
- Calculates Shannon entropy for every section to detect packed or encrypted sections.

### Stage 3: Symbol, Import, Export & Relocation Extraction
- Extracts all static/dynamic symbols and marks function symbols.
- Normalizes imports into module:symbol bindings and captures Import Address Table (IAT) addresses.
- Extracts export ordinals and entry RVAs.
- Parses base relocations and dynamic fixup tables.

### Stage 4: Seed Collection
- Harvests high-confidence execution entry points:
  1. Primary binary entry point (`entry_point`).
  2. Executable section start addresses.
  3. Exported function addresses.
  4. Function symbols from debug tables.
  5. User-supplied custom seed addresses.

### Stage 5: Recursive Descent Function & CFG Recovery
- Disassembles instruction streams using architecture-tuned Capstone instances.
- Explores branches (unconditional jumps, conditional branch fall-throughs, calls).
- Segments basic blocks on branch targets and returns.
- Performs linear sweep gap filling over unreached executable spans.
- Computes caller/callee links and function boundaries.

### Stage 6: Multi-Encoding String Extraction
- Scans both data and code sections for valid UTF-8, ASCII, and UTF-16 strings exceeding the length threshold (default: 4).
- Computes virtual addresses and RVAs for every string.

### Stage 7: Typed Cross-Reference (XREF) Graph Generation
- Analyzes instruction operands and target addresses:
  - Call & Jump targets -> `ReferenceType.CALL`, `ReferenceType.JUMP`.
  - x86_64 RIP-relative operands -> `ReferenceType.STRING_REF`, `ReferenceType.DATA_READ/WRITE`, `ReferenceType.IMPORT_REF`.
  - ARM64 `ADRP` + `LDR`/`ADD` pairs -> resolves multi-instruction page-offset addresses to string and data references.
- Populates bidirectional indices (`xrefs_to` and `xrefs_from`).

### Stage 8: Canonical IR Assembly & Dual-Storage Persistence
- Emits complete `AnalysisRun` model.
- Populates indexed SQLite tables (`artifacts`, `sections`, `symbols`, `imports`, `exports`, `functions`, `basic_blocks`, `instructions`, `strings`, `references`).
- Emits newline-delimited JSONL stream files.
- Generates markdown and HTML reports.
