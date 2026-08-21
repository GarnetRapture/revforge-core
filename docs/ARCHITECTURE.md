# RevForge Core System Architecture

RevForge Core is structured into decoupled, modular layers designed for deterministic execution, strict typed contracts, and full extensibility across native binaries, managed runtimes, game engines, and data containers.

```
+-------------------------------------------------------------------------------+
|                             Presentation Layer                                |
|   CLI (Typer + Rich)   |   TUI (Textual)   |   HTML Reports   |   Markdown    |
+-------------------------------------------------------------------------------+
|                         High-Level Scripting SDK                              |
|   revforge_core.sdk (Functions, Segments, Bytes, FlowChart, XrefsTo, Iterators)|
+-------------------------------------------------------------------------------+
|                       Query, Diff & Verification                              |
|   QueryEngine (DSL)    |    IRDiffEngine   |   WorkspaceValidator (Checks)   |
+-------------------------------------------------------------------------------+
|                       Core Analysis Orchestrator                              |
|   AnalysisOrchestrator  |  Workspace (SQLite3 + JSONL) |  Confidence & Evidence|
+-------------------------------------------------------------------------------+
|                       Binary Analysis & Recovery                              |
|   BinaryLoader (LIEF)  | FastDisassembler (Capstone) | FunctionRecoveryEngine |
|   CFGBuilder (Blocks)  | XrefEngine (Typed References) | Extractors (Strings) |
+-------------------------------------------------------------------------------+
|                           Plugin Architecture                                 |
|   Native (PE/ELF/MachO)| Managed (.NET/Java)| Game (Unity/IL2CPP)| Data/Proto |
+-------------------------------------------------------------------------------+
|                      Canonical Intermediate Rep (IR)                          |
|   Pydantic V2 Models   | Deterministic Identifiers  | JSON/JSONL Serialization|
+-------------------------------------------------------------------------------+
```

---

## 1. Architectural Layers & Responsibilities

### 1.1 Canonical Intermediate Representation (`revforge_core.ir`)
- **Normalized Domain Models**: Pydantic V2 immutable frozen models representing binary entities (`ArtifactIR`, `SectionIR`, `SegmentIR`, `SymbolIR`, `ImportIR`, `ExportIR`, `RelocationIR`, `FunctionIR`, `BasicBlockIR`, `InstructionIR`, `StringEntityIR`, `ReferenceIR`, `DataObjectIR`, `ClaimIR`).
- **Deterministic Identifiers**: Canonical naming schemas ensuring reproducible entity IDs across runs (`artifact:{sha256}`, `function:{artifact}:{rva}`, `ref:{artifact}:{from}->{to}:{type}`).

### 1.2 Binary Loading & Address Space Translation (`revforge_core.binary`)
- **`BinaryLoader`**: Wraps LIEF binary parsing while providing raw file slicing, virtual address translation, section characteristics extraction, and entropy calculation.
- **`AddressSpace`**: Translates bidirectionally between File Offset, Relative Virtual Address (RVA), Virtual Address (VA), and Section Relative Offset with boundary checking.
- **`MultiArchDisassembler` & `FastDisassembler`**: Architecture-aware disassemblers configuring Capstone modes (x86_16/32/64, ARM Thumb/ARM32, ARM64) with operand extraction.
- **`FunctionRecoveryEngine`**: Hybrid recursive descent engine starting from execution entry points, symbols, exports, and section bounds, resolving branch targets and linear sweep gap filling.
- **`XrefEngine`**: Discovers and indexes typed cross-references (Calls, Jumps, Data Reads, Data Writes, String References, Import/Export refs) with RIP-relative and ARM64 ADRP tracking.

### 1.3 Plugin Subsystem (`revforge_core.plugins`)
- **Extensible Registry**: Standardized `IdentifierPlugin` interface returning confidence-ranked `PluginResult` and `Evidence` trails.
- **Native Parsers**: PE (`.exe`, `.dll`), ELF (`.so`, `.elf`), Mach-O (`.dylib`, fat universal binaries).
- **Managed & Virtual Runtimes**: Android DEX/APK, .NET BSJB Metadata streams, Java `.class` bytecode constant pools.
- **Game Engine & Asset Indexers**: Unity `UnityFS`/`UnityRaw` asset bundles, IL2CPP `global-metadata.dat` type definitions.
- **Data & Protocol Decoders**: SQLite databases, Protobuf varint schemas, HTTP Archive (HAR) captures, ZIP/TAR archives.

### 1.4 Orchestration & Workspace Management (`revforge_core.core`)
- **`AnalysisOrchestrator`**: End-to-end analysis pipeline orchestrating identification -> memory loading -> disassembling -> function/CFG recovery -> string extraction -> xref indexing -> workspace persistence.
- **`Workspace`**: Dual-storage lifecycle management containing both an ACID SQLite 3 relational database and JSONL stream dumps.

### 1.5 High-Level Scripting SDK (`revforge_core.sdk`)
- Native Python API for automated scripts and AI agents. Provides database session handling, function lookup, memory read helpers (`get_byte`, `get_dword`, `get_qword`), CFG flowcharts, and xref queries without low-level parsing boilerplate.

---

## 2. Evidence-First Design
Every decision made by RevForge Core is backed by an `Evidence` record containing:
- **`kind`**: Type of evidence (e.g. `FORMAT_MAGIC`, `HEADER_FIELD`, `SECTION_FLAG`, `INSTRUCTION_PATTERN`).
- **`file_offset`** & **`raw_bytes`**: Physical file location and byte trace.
- **`confidence`**: Confidence level (`CONFIRMED`, `PROBABLE`, `CANDIDATE`, `HEURISTIC`, `UNVERIFIED`).
- **`source`**: Plugin or analyzer component that produced the observation.
