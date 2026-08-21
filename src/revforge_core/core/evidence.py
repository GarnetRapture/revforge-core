"""Evidence records that tie an analysis result back to bytes in a file.

Every claim RevForge makes must be traceable to the exact location that produced
it. An :class:`Evidence` record names the file offset it was read from and the
raw bytes found there, so a reader can verify the conclusion independently
instead of trusting the analyser.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class EvidenceKind(StrEnum):
    """What kind of observation an evidence record captures."""

    FORMAT_MAGIC = "format_magic"
    """A signature that identifies the container format."""

    HEADER_FIELD = "header_field"
    """A named field read out of a format header."""

    DERIVED = "derived"
    """A conclusion computed from other evidence rather than read directly."""


class Evidence(BaseModel):
    """A single traceable observation supporting an analysis result."""

    model_config = ConfigDict(frozen=True)

    kind: EvidenceKind
    description: str = Field(
        description="What was observed, phrased so it can be checked by hand."
    )
    source: str = Field(description="Identifier of the component that observed it.")
    file_offset: int | None = Field(
        default=None,
        ge=0,
        description="Absolute offset in the file, when the observation was read from one.",
    )
    raw_bytes: str | None = Field(
        default=None,
        description="Lowercase hex of the bytes at file_offset that were read.",
    )

    @classmethod
    def from_field(
        cls,
        *,
        description: str,
        source: str,
        data: bytes,
        offset: int,
        size: int,
        kind: EvidenceKind = EvidenceKind.HEADER_FIELD,
    ) -> "Evidence":
        """Build a record by slicing the bytes actually present at ``offset``.

        The slice is taken from ``data`` rather than supplied by the caller, so
        the recorded bytes cannot drift away from the file they describe. A
        truncated file yields a shorter slice instead of an exception; the
        shortfall is visible in the recorded hex.
        """
        return cls(
            kind=kind,
            description=description,
            source=source,
            file_offset=offset,
            raw_bytes=data[offset : offset + size].hex(),
        )

    @classmethod
    def derived(cls, *, description: str, source: str) -> "Evidence":
        """Build a record for a conclusion that was computed, not read."""
        return cls(kind=EvidenceKind.DERIVED, description=description, source=source)
