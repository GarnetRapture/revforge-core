"""Exception hierarchy for RevForge Core.

Analysis failures are reported as specific exceptions rather than as empty
results, so that "nothing was found" can never be confused with "the analyser
could not look". Each class records the artifact it concerns.
"""

from __future__ import annotations

from pathlib import Path


class RevForgeError(Exception):
    """Base exception for every error raised by RevForge."""


class ArtifactError(RevForgeError):
    """An error concerning a specific file on disk."""

    def __init__(self, message: str, *, path: Path | str) -> None:
        self.path = Path(path)
        super().__init__(f"{message} [{self.path}]")


class ArtifactNotFoundError(ArtifactError):
    """The requested file does not exist or is not a regular file."""


class ParsingError(ArtifactError):
    """The file could not be parsed as any container format RevForge knows."""


class MalformedBinaryError(ParsingError):
    """The container format was recognised, but its contents are inconsistent.

    Raised when a header is present and readable yet describes a file that
    cannot exist, such as one whose declared tables extend past its end.
    """


CorruptBinaryError = MalformedBinaryError



class UnsupportedFormatError(ParsingError):
    """The file is intact but its container format has no parser."""


class UnsupportedArchitectureError(RevForgeError):
    """The architecture named by the file has no analysis backend.

    Raised instead of silently falling back to another architecture, which would
    produce confident but wrong disassembly.
    """

    def __init__(self, message: str, *, machine: str, format_name: str) -> None:
        self.machine = machine
        self.format_name = format_name
        super().__init__(f"{message} (format={format_name}, machine={machine})")


class AddressError(RevForgeError):
    """Base class for failures in address translation or memory access."""


class InvalidAddressError(AddressError):
    """An address does not fall inside any mapped region of the image."""


class MemoryAccessError(AddressError):
    """A mapped address could not be read for the requested length."""
