"""RevForge Core SDK Memory Segment / Section Management."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntFlag
from typing import Optional

from revforge_core.sdk.session import BADADDR, AnalysisSession


class SegmentPermissions(IntFlag):
    EXECUTE = 1
    WRITE = 2
    READ = 4


@dataclass
class SegmentDescriptor:
    """Represents a virtual memory segment or executable section."""

    start_ea: int = BADADDR
    end_ea: int = BADADDR
    name: str = ""
    segment_class: str = "CODE"
    permissions: SegmentPermissions = SegmentPermissions.READ | SegmentPermissions.EXECUTE
    alignment: int = 0x1000
    bitness: int = 64

    @property
    def size(self) -> int:
        return max(0, self.end_ea - self.start_ea)

    def contains(self, ea: int) -> bool:
        return self.start_ea <= ea < self.end_ea


def get_segment(ea: int) -> Optional[SegmentDescriptor]:
    """Retrieve the segment enclosing the given address."""
    session = AnalysisSession.get()
    if not session.run:
        return None

    for sec in session.run.sections:
        end = sec.va + max(sec.virtual_size, sec.raw_size)
        if sec.va <= ea < end:
            perms = SegmentPermissions(0)
            if sec.is_readable:
                perms |= SegmentPermissions.READ
            if sec.is_writable:
                perms |= SegmentPermissions.WRITE
            if sec.is_executable:
                perms |= SegmentPermissions.EXECUTE

            sclass = "CODE" if sec.is_executable else ("DATA" if sec.is_writable else "CONST")
            return SegmentDescriptor(
                start_ea=sec.va,
                end_ea=end,
                name=sec.name,
                segment_class=sclass,
                permissions=perms,
                alignment=sec.alignment,
                bitness=session.run.architecture.bits,
            )

    return None


def get_segment_by_name(name: str) -> Optional[SegmentDescriptor]:
    """Retrieve segment matching the given name."""
    session = AnalysisSession.get()
    if not session.run:
        return None

    for sec in session.run.sections:
        if sec.name == name:
            return get_segment(sec.va)
    return None


def get_segment_qty() -> int:
    """Return total count of mapped segments."""
    session = AnalysisSession.get()
    return len(session.run.sections) if session.run else 0


def get_segment_by_index(index: int) -> Optional[SegmentDescriptor]:
    """Retrieve segment at ordinal index sorted by start address."""
    session = AnalysisSession.get()
    if not session.run or index < 0 or index >= len(session.run.sections):
        return None

    sorted_secs = sorted(session.run.sections, key=lambda s: s.va)
    return get_segment(sorted_secs[index].va)
