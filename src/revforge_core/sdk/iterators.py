"""RevForge Core SDK Generator Iterators for High-Level Scripting."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, Optional, Tuple

from revforge_core.sdk.session import AnalysisSession
from revforge_core.sdk.xrefs import XrefRecord, get_xrefs_from, get_xrefs_to


def Functions(start_ea: Optional[int] = None, end_ea: Optional[int] = None) -> Iterator[int]:
    """Iterate over all recovered function entry addresses."""
    session = AnalysisSession.get()
    if not session.run:
        return

    funcs = sorted(session.run.functions.values(), key=lambda f: f.entry_va)
    for f in funcs:
        if start_ea is not None and f.entry_va < start_ea:
            continue
        if end_ea is not None and f.entry_va >= end_ea:
            break
        yield f.entry_va


def Segments() -> Iterator[int]:
    """Iterate over all segment start addresses."""
    session = AnalysisSession.get()
    if not session.run:
        return

    for sec in sorted(session.run.sections, key=lambda s: s.va):
        yield sec.va


@dataclass
class StringItem:
    ea: int
    length: int
    encoding: str
    value: str

    def __str__(self) -> str:
        return self.value


def Strings() -> Iterator[StringItem]:
    """Iterate over all discovered strings."""
    session = AnalysisSession.get()
    if not session.run:
        return

    for s in session.run.strings.values():
        yield StringItem(ea=s.va, length=s.length, encoding=s.encoding, value=s.text)


def Names() -> Iterator[Tuple[int, str]]:
    """Iterate over all named items as (ea, name) pairs."""
    session = AnalysisSession.get()
    if not session.run:
        return

    for func in session.run.functions.values():
        yield (func.entry_va, func.name)

    for exp in session.run.exports:
        if exp.name:
            yield (exp.va, exp.name)

    for sym in session.run.symbols:
        if sym.name:
            yield (sym.va, sym.name)


def Heads(start_ea: Optional[int] = None, end_ea: Optional[int] = None) -> Iterator[int]:
    """Iterate over all instruction head addresses."""
    session = AnalysisSession.get()
    if not session.run:
        return

    insns = sorted(session.run.instructions.values(), key=lambda i: i.va)
    for insn in insns:
        if start_ea is not None and insn.va < start_ea:
            continue
        if end_ea is not None and insn.va >= end_ea:
            break
        yield insn.va


def XrefsTo(ea: int) -> Iterator[XrefRecord]:
    """Iterate over all cross-references pointing to address."""
    return get_xrefs_to(ea)


def XrefsFrom(ea: int) -> Iterator[XrefRecord]:
    """Iterate over all cross-references originating from address."""
    return get_xrefs_from(ea)


def CodeRefsTo(ea: int) -> Iterator[int]:
    """Iterate over code addresses that call or jump to ea."""
    for ref in get_xrefs_to(ea):
        if ref.is_code:
            yield ref.from_ea


def CodeRefsFrom(ea: int) -> Iterator[int]:
    """Iterate over code addresses referenced from ea."""
    for ref in get_xrefs_from(ea):
        if ref.is_code:
            yield ref.to_ea


def DataRefsTo(ea: int) -> Iterator[int]:
    """Iterate over instruction addresses accessing data at ea."""
    for ref in get_xrefs_to(ea):
        if not ref.is_code:
            yield ref.from_ea


def DataRefsFrom(ea: int) -> Iterator[int]:
    """Iterate over data addresses accessed from instruction at ea."""
    for ref in get_xrefs_from(ea):
        if not ref.is_code:
            yield ref.to_ea
