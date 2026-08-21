"""Raw binary artifact level diffing."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from revforge_core.binary.image import Artifact


@dataclass
class BinaryDiffResult:
    old_sha256: str
    new_sha256: str
    old_size: int
    new_size: int
    size_delta: int
    identical: bool


class BinaryDiffEngine:
    """Compares raw binary metadata and hash digests."""

    @staticmethod
    def diff(old_path: Path | str, new_path: Path | str) -> BinaryDiffResult:
        old_art = Artifact.from_path(old_path)
        new_art = Artifact.from_path(new_path)

        return BinaryDiffResult(
            old_sha256=old_art.sha256,
            new_sha256=new_art.sha256,
            old_size=old_art.size,
            new_size=new_art.size,
            size_delta=new_art.size - old_art.size,
            identical=old_art.sha256 == new_art.sha256,
        )
