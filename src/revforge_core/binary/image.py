"""The artifact under analysis and the result of identifying it.

Identification is the first thing RevForge does to any file and the contract
every later stage builds on: it names the container format, resolves the
architecture to a real backend, and records the bytes that justified both.
"""

from __future__ import annotations

import hashlib
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from revforge_core.binary.architecture import ArchitectureDescriptor
from revforge_core.core.errors import ArtifactNotFoundError
from revforge_core.core.evidence import Evidence

_HASH_CHUNK_SIZE = 1024 * 1024


class BinaryFormat(StrEnum):
    """A container format RevForge can parse."""

    PE = "pe"
    ELF = "elf"
    MACHO = "macho"


class Artifact(BaseModel):
    """A file on disk, identified by content rather than by name."""

    model_config = ConfigDict(frozen=True)

    path: Path
    size: int = Field(ge=0, description="File size in bytes.")
    sha256: str = Field(description="Lowercase hex SHA-256 of the file contents.")

    @property
    def id(self) -> str:
        """The stable identifier for this artifact: ``artifact:<sha256>``."""
        return f"artifact:{self.sha256}"

    @classmethod
    def from_path(cls, path: Path | str) -> "Artifact":
        """Hash and measure a file.

        Raises:
            ArtifactNotFoundError: if the path is missing or is not a regular
                file. Directories and devices are rejected here rather than
                producing a confusing parse failure later.
        """
        resolved = Path(path)
        if not resolved.exists():
            raise ArtifactNotFoundError("file does not exist", path=resolved)
        if not resolved.is_file():
            raise ArtifactNotFoundError("path is not a regular file", path=resolved)

        digest = hashlib.sha256()
        size = 0
        with resolved.open("rb") as handle:
            while chunk := handle.read(_HASH_CHUNK_SIZE):
                digest.update(chunk)
                size += len(chunk)

        return cls(path=resolved, size=size, sha256=digest.hexdigest())


class IdentificationReport(BaseModel):
    """What RevForge determined about a file, with the evidence for it."""

    model_config = ConfigDict(frozen=True)

    artifact: Artifact
    format: BinaryFormat
    architecture: ArchitectureDescriptor
    entry_point: int = Field(description="Entry point as a virtual address.")
    image_base: int = Field(description="Preferred load address of the image.")
    parser: str = Field(description="Identifier of the parser that produced this.")
    parser_version: str = Field(description="Version of that parser.")
    evidence: tuple[Evidence, ...] = Field(
        default=(),
        description="Observations that justify the format and architecture above.",
    )
