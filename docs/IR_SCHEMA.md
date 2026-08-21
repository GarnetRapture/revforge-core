# RevForge Canonical Intermediate Representation (IR) Specification

The RevForge Canonical IR is a strongly typed, deterministic data representation model. All binary artifacts, analysis runs, code structures, and references are serialized according to strict Pydantic V2 schemas.

---

## 1. Deterministic Identifier Rules

All entity identifiers are deterministically generated to guarantee reproducible cross-referencing across multiple runs and diffing engines.

| Entity Type | Identifier Format | Example |
| :--- | :--- | :--- |
| **Artifact** | `artifact:{sha256}` | `artifact:e1f89acc9bad3c3fbb1619553bb3b2fa5d286...` |
| **Section** | `section:{artifact_id}:0x{rva:X}:{name}` | `section:artifact:e1f8...:0x1000:.text` |
| **Segment** | `segment:{artifact_id}:0x{va:X}:{name}` | `segment:artifact:e1f8...:0x401000:LOAD_0` |
| **Symbol** | `symbol:{artifact_id}:0x{rva:X}:{name}` | `symbol:artifact:e1f8...:0x1120:main` |
| **Import** | `import:{artifact_id}:{module}:{symbol}` | `import:artifact:e1f8...:KERNEL32.dll:CreateFileA` |
| **Export** | `export:{artifact_id}:{name_or_ordinal}:0x{rva:X}` | `export:artifact:e1f8...:DllMain:0x1000` |
| **Relocation** | `reloc:{artifact_id}:0x{rva:X}:{index}` | `reloc:artifact:e1f8...:0x1045:0` |
| **Function** | `function:{artifact_id}:0x{entry_rva:X}` | `function:artifact:e1f8...:0x1000` |
| **Basic Block** | `block:{artifact_id}:0x{start_rva:X}` | `block:artifact:e1f8...:0x1000` |
| **Instruction** | `instruction:{artifact_id}:0x{rva:X}` | `instruction:artifact:e1f8...:0x1000` |
| **String** | `string:{artifact_id}:0x{rva:X}` | `string:artifact:e1f8...:0x2050` |
| **Data Object** | `data:{artifact_id}:0x{rva:X}` | `data:artifact:e1f8...:0x3000` |
| **Reference** | `ref:{artifact_id}:{from_id}->{to_id}:{ref_type}` | `ref:artifact:e1f8...:instruction:...->string:...:string_ref` |
| **Claim** | `claim:{artifact_id}:{claim_type}:{index}` | `claim:artifact:e1f8...:compiler_msvc:0` |

---

## 2. Core Entity Schemas

### 2.1 FunctionIR
```json
{
  "id": "function:artifact:e1f8...:0x1000",
  "artifact_id": "artifact:e1f8...",
  "name": "sub_1000",
  "entry_va": 4198400,
  "entry_rva": 4096,
  "size_bytes": 48,
  "basic_block_ids": [
    "block:artifact:e1f8...:0x1000",
    "block:artifact:e1f8...:0x1020"
  ],
  "confidence": "confirmed",
  "is_export": false,
  "is_import_thunk": false,
  "caller_ids": [],
  "callee_ids": ["function:artifact:e1f8...:0x1500"],
  "string_ref_ids": ["string:artifact:e1f8...:0x2050"]
}
```

### 2.2 BasicBlockIR
```json
{
  "id": "block:artifact:e1f8...:0x1000",
  "artifact_id": "artifact:e1f8...",
  "function_id": "function:artifact:e1f8...:0x1000",
  "start_va": 4198400,
  "end_va": 4198432,
  "start_rva": 4096,
  "end_rva": 4128,
  "instruction_ids": [
    "instruction:artifact:e1f8...:0x1000",
    "instruction:artifact:e1f8...:0x1005"
  ],
  "predecessor_ids": [],
  "successor_ids": ["block:artifact:e1f8...:0x1020"],
  "terminator_type": "conditional_branch"
}
```

### 2.3 InstructionIR
```json
{
  "id": "instruction:artifact:e1f8...:0x1000",
  "artifact_id": "artifact:e1f8...",
  "function_id": "function:artifact:e1f8...:0x1000",
  "block_id": "block:artifact:e1f8...:0x1000",
  "va": 4198400,
  "rva": 4096,
  "file_offset": 1024,
  "size": 5,
  "mnemonic": "call",
  "op_str": "0x401500",
  "bytes_hex": "e8fb040000",
  "branch_type": "call",
  "target_va": 4199680,
  "is_branch": true,
  "is_call": true,
  "is_ret": false
}
```

### 2.4 ReferenceIR (XREF)
```json
{
  "id": "ref:artifact:e1f8...:instruction:artifact:...->string:artifact:...:string_ref",
  "artifact_id": "artifact:e1f8...",
  "from_id": "instruction:artifact:e1f8...:0x1005",
  "to_id": "string:artifact:e1f8...:0x2050",
  "ref_type": "string_ref",
  "from_va": 4198405,
  "to_va": 4202576,
  "from_rva": 4101,
  "to_rva": 8272,
  "confidence": "confirmed",
  "evidence_ids": []
}
```

---

## 3. Reference Types

The `ReferenceType` enumeration classifies the semantic nature of code and data cross-references:
- `CALL`: Direct or indirect function call.
- `JUMP`: Direct or indirect control transfer (unconditional/conditional jump).
- `FALLTHROUGH`: Sequential instruction execution transition across block boundaries.
- `DATA_READ`: Memory read access to static or global data.
- `DATA_WRITE`: Memory write access to global variables or pointers.
- `STRING_REF`: Reference pointing to an extracted literal or unicode string.
- `IMPORT_REF`: Reference resolving through an Import Address Table (IAT) or GOT entry.
- `EXPORT_REF`: Export table pointer to a function or symbol.
- `RELOCATION_REF`: Base relocation entry pointer.
- `TYPE_REF`: Managed metadata type hierarchy or method table reference.
- `CLAIM_REF`: Evidence link confirming an architecture or compiler claim.
