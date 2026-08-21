"""RevForge Core High-Level Reverse Engineering SDK."""

from revforge_core.sdk.bytes import (
    get_byte,
    get_bytes,
    get_dword,
    get_item_end,
    get_item_head,
    get_item_size,
    get_qword,
    get_word,
)
from revforge_core.sdk.decompiler import decompile
from revforge_core.sdk.flow import BasicBlock, FlowChart

from revforge_core.sdk.functions import (
    FunctionDescriptor,
    FunctionFlags,
    get_function,
    get_function_by_index,
    get_function_name,
    get_function_qty,
)
from revforge_core.sdk.instructions import InstructionDescriptor, decode_instruction, disasm_line
from revforge_core.sdk.iterators import (
    CodeRefsFrom,
    CodeRefsTo,
    DataRefsFrom,
    DataRefsTo,
    Functions,
    Heads,
    Names,
    Segments,
    StringItem,
    Strings,
    XrefsFrom,
    XrefsTo,
)
from revforge_core.sdk.segments import (
    SegmentDescriptor,
    SegmentPermissions,
    get_segment,
    get_segment_by_index,
    get_segment_by_name,
    get_segment_qty,
)
from revforge_core.sdk.session import AnalysisSession, BADADDR, open_database
from revforge_core.sdk.xrefs import (
    CodeXrefType,
    DataXrefType,
    XrefRecord,
    get_first_code_xref_to,
    get_first_data_xref_to,
    get_xrefs_from,
    get_xrefs_to,
)

__all__ = [
    "BADADDR",
    "AnalysisSession",
    "BasicBlock",
    "CodeRefsFrom",
    "CodeRefsTo",
    "CodeXrefType",
    "DataRefsFrom",
    "DataRefsTo",
    "DataXrefType",
    "FlowChart",
    "FunctionDescriptor",
    "FunctionFlags",
    "Functions",
    "Heads",
    "InstructionDescriptor",
    "Names",
    "SegmentDescriptor",
    "SegmentPermissions",
    "Segments",
    "StringItem",
    "Strings",
    "XrefRecord",
    "XrefsFrom",
    "XrefsTo",
    "decode_instruction",
    "decompile",
    "disasm_line",

    "get_byte",
    "get_bytes",
    "get_dword",
    "get_first_code_xref_to",
    "get_first_data_xref_to",
    "get_function",
    "get_function_by_index",
    "get_function_name",
    "get_function_qty",
    "get_item_end",
    "get_item_head",
    "get_item_size",
    "get_qword",
    "get_segment",
    "get_segment_by_index",
    "get_segment_by_name",
    "get_segment_qty",
    "get_word",
    "get_xrefs_from",
    "get_xrefs_to",
    "open_database",
]
