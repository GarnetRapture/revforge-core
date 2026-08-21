"""Confidence grading shared by every analysis result.

A single vocabulary keeps confirmed facts separate from heuristic inference, so
that a caller can always tell what the analyser actually proved from what it
merely suspects.
"""

from __future__ import annotations

from enum import StrEnum


class Confidence(StrEnum):
    """How strongly an analysis result is supported by evidence.

    The grades are ordered from strongest to weakest; use :func:`is_at_least`
    rather than comparing members directly, because ``StrEnum`` compares
    alphabetically.
    """

    CONFIRMED = "confirmed"
    """Read directly from an authoritative structure in the file."""

    CORRELATED = "correlated"
    """Derived by agreement between two or more independent observations."""

    CANDIDATE = "candidate"
    """Produced by a heuristic that is usually, but not always, correct."""

    HYPOTHESIS = "hypothesis"
    """A conjecture retained for further checking; never treat as fact."""


_ORDER: dict[Confidence, int] = {
    Confidence.CONFIRMED: 3,
    Confidence.CORRELATED: 2,
    Confidence.CANDIDATE: 1,
    Confidence.HYPOTHESIS: 0,
}


def rank(confidence: Confidence) -> int:
    """Return the strength of ``confidence`` as an integer; higher is stronger."""
    return _ORDER[confidence]


def is_at_least(confidence: Confidence, minimum: Confidence) -> bool:
    """Return whether ``confidence`` is at least as strong as ``minimum``."""
    return _ORDER[confidence] >= _ORDER[minimum]
