"""Configuration options for RevForge analysis pipeline."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalysisConfig(BaseModel):
    """Execution settings for an analysis session."""

    min_string_length: int = Field(default=4, ge=2, description="Minimum length for extracted strings.")
    include_executable_strings: bool = Field(default=True, description="Scan code sections for strings.")
    enable_linear_sweep: bool = Field(default=True, description="Run gap linear sweep for function prologues.")
    strict: bool = Field(default=False, description="Fail immediately on partial analysis warnings.")
    log_level: str = Field(default="INFO", description="Logging verbosity.")
    custom_seeds: list[int] = Field(default_factory=list, description="Additional function entry VAs.")
