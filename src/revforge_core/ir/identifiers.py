"""Deterministic, canonical identifier generators for all IR entities."""

from __future__ import annotations


def make_artifact_id(sha256: str) -> str:
    return f"artifact:{sha256.lower()}"


def make_section_id(artifact_id: str, rva: int, name: str = "") -> str:
    clean_name = name.strip().replace(" ", "_") or "sec"
    return f"section:{artifact_id}:0x{rva:X}:{clean_name}"


def make_segment_id(artifact_id: str, va: int, name: str = "") -> str:
    clean_name = name.strip().replace(" ", "_") or "seg"
    return f"segment:{artifact_id}:0x{va:X}:{clean_name}"


def make_symbol_id(artifact_id: str, rva: int, name: str) -> str:
    return f"symbol:{artifact_id}:0x{rva:X}:{name}"


def make_import_id(artifact_id: str, module: str, symbol: str) -> str:
    return f"import:{artifact_id}:{module}:{symbol}"


def make_export_id(artifact_id: str, name_or_ordinal: str | int, rva: int) -> str:
    return f"export:{artifact_id}:{name_or_ordinal}:0x{rva:X}"


def make_function_id(artifact_id: str, rva: int) -> str:
    return f"function:{artifact_id}:0x{rva:X}"


def make_basic_block_id(artifact_id: str, rva: int) -> str:
    return f"block:{artifact_id}:0x{rva:X}"


def make_instruction_id(artifact_id: str, rva: int) -> str:
    return f"instruction:{artifact_id}:0x{rva:X}"


def make_string_id(artifact_id: str, rva: int) -> str:
    return f"string:{artifact_id}:0x{rva:X}"


def make_data_object_id(artifact_id: str, rva: int) -> str:
    return f"data:{artifact_id}:0x{rva:X}"


def make_reference_id(artifact_id: str, from_id: str, to_id: str, ref_type: str) -> str:
    return f"ref:{artifact_id}:{from_id}->{to_id}:{ref_type.lower()}"


def make_claim_id(artifact_id: str, claim_type: str, index: int) -> str:
    return f"claim:{artifact_id}:{claim_type}:{index}"
