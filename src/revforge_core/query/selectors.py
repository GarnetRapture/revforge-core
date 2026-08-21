"""Query string parser and selector AST for AI/CLI querying."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import re
from typing import Optional


class TargetEntity(StrEnum):
    FUNCTIONS = "functions"
    STRINGS = "strings"
    IMPORTS = "imports"
    EXPORTS = "exports"
    SECTIONS = "sections"
    SYMBOLS = "symbols"
    REFERENCES = "references"
    INSTRUCTIONS = "instructions"
    PATH = "path"


class QueryOperator(StrEnum):
    ALL = "all"
    CONTAINS = "contains"
    REFERENCING_STRING = "referencing_string"
    CALLING_IMPORT = "calling_import"
    AT_ADDRESS = "at_address"
    NAME_EQUALS = "name_equals"
    PATH_BETWEEN = "path_between"


@dataclass
class QuerySelector:
    """Parsed query statement."""

    target: TargetEntity
    operator: QueryOperator
    argument: Optional[str] = None
    from_entity: Optional[str] = None
    to_entity: Optional[str] = None
    min_confidence: Optional[str] = None


def parse_query(query_str: str) -> QuerySelector:
    """Parse a high-level query string into a structured QuerySelector.

    Examples:
        'functions' -> TargetEntity.FUNCTIONS, ALL
        'strings contains "https://"' -> TargetEntity.STRINGS, CONTAINS, "https://"
        'functions referencing string contains "admin"' -> TargetEntity.FUNCTIONS, REFERENCING_STRING, "admin"
        'functions calling import "CreateFile"' -> TargetEntity.FUNCTIONS, CALLING_IMPORT, "CreateFile"
        'path from function:sub_401000 to import:ExitProcess' -> TargetEntity.PATH, PATH_BETWEEN
    """
    q = query_str.strip()

    # Path query: path from <X> to <Y>
    path_match = re.search(r"path\s+from\s+(\S+)\s+to\s+(\S+)", q, re.IGNORECASE)
    if path_match:
        return QuerySelector(
            target=TargetEntity.PATH,
            operator=QueryOperator.PATH_BETWEEN,
            from_entity=path_match.group(1),
            to_entity=path_match.group(2),
        )

    # Functions referencing string contains "..."
    fn_str_match = re.search(
        r"functions?\s+referencing\s+strings?\s+(?:contains?\s+)?[\"']?([^\"']+)[\"']?",
        q,
        re.IGNORECASE,
    )
    if fn_str_match:
        return QuerySelector(
            target=TargetEntity.FUNCTIONS,
            operator=QueryOperator.REFERENCING_STRING,
            argument=fn_str_match.group(1),
        )

    # Functions calling import "..."
    fn_imp_match = re.search(
        r"functions?\s+(?:calling|referencing)\s+imports?\s+[\"']?([^\"']+)[\"']?",
        q,
        re.IGNORECASE,
    )
    if fn_imp_match:
        return QuerySelector(
            target=TargetEntity.FUNCTIONS,
            operator=QueryOperator.CALLING_IMPORT,
            argument=fn_imp_match.group(1),
        )

    # Strings contains "..."
    str_match = re.search(r"strings?\s+contains?\s+[\"']?([^\"']+)[\"']?", q, re.IGNORECASE)
    if str_match:
        return QuerySelector(
            target=TargetEntity.STRINGS,
            operator=QueryOperator.CONTAINS,
            argument=str_match.group(1),
        )

    # Entity at address
    addr_match = re.search(r"(0x[0-9a-fA-F]+|\d+)", q)
    if q.startswith("at ") and addr_match:
        return QuerySelector(
            target=TargetEntity.FUNCTIONS,
            operator=QueryOperator.AT_ADDRESS,
            argument=addr_match.group(1),
        )

    # Simple keywords
    lower_q = q.lower()
    if "func" in lower_q:
        return QuerySelector(target=TargetEntity.FUNCTIONS, operator=QueryOperator.ALL)
    if "string" in lower_q:
        return QuerySelector(target=TargetEntity.STRINGS, operator=QueryOperator.ALL)
    if "import" in lower_q:
        return QuerySelector(target=TargetEntity.IMPORTS, operator=QueryOperator.ALL)
    if "export" in lower_q:
        return QuerySelector(target=TargetEntity.EXPORTS, operator=QueryOperator.ALL)
    if "section" in lower_q:
        return QuerySelector(target=TargetEntity.SECTIONS, operator=QueryOperator.ALL)
    if "symbol" in lower_q:
        return QuerySelector(target=TargetEntity.SYMBOLS, operator=QueryOperator.ALL)
    if "ref" in lower_q or "xref" in lower_q:
        return QuerySelector(target=TargetEntity.REFERENCES, operator=QueryOperator.ALL)

    return QuerySelector(target=TargetEntity.FUNCTIONS, operator=QueryOperator.ALL)
