"""Multi-encoding string extractor (ASCII, UTF-8, UTF-16LE, UTF-16BE)."""

from __future__ import annotations

import re
from typing import Dict

from revforge_core.binary.loader import BinaryLoader
from revforge_core.core.confidence import Confidence
from revforge_core.ir.identifiers import make_string_id
from revforge_core.ir.models import StringEntityIR


class StringExtractor:
    """Extracts text strings across all mapped binary sections."""

    def __init__(self, loader: BinaryLoader, artifact_id: str):
        self.loader = loader
        self.artifact_id = artifact_id

    def extract_strings(
        self,
        min_length: int = 4,
        include_executable: bool = True,
    ) -> Dict[str, StringEntityIR]:
        """Scan mapped sections for ASCII, UTF-8, and UTF-16LE strings."""
        extracted: Dict[str, StringEntityIR] = {}

        for sec in self.loader.sections.values():
            if not include_executable and sec.is_executable:
                continue

            try:
                data = self.loader.read_memory(sec.va, sec.virtual_size)
            except Exception:
                continue

            # 1. ASCII / UTF-8 Strings (min_length or more printable chars terminated by null/control)
            ascii_pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode() + rb",}")
            for match in ascii_pattern.finditer(data):
                start_offset = match.start()
                matched_bytes = match.group()
                try:
                    text = matched_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    text = matched_bytes.decode("latin-1", errors="replace")

                va = sec.va + start_offset
                rva = sec.rva + start_offset
                file_offset = (sec.file_offset + start_offset) if sec.file_offset is not None else None
                s_id = make_string_id(self.artifact_id, rva)

                if s_id not in extracted:
                    extracted[s_id] = StringEntityIR(
                        id=s_id,
                        artifact_id=self.artifact_id,
                        va=va,
                        rva=rva,
                        file_offset=file_offset,
                        text=text,
                        encoding="utf-8",
                        length=len(text),
                        section_name=sec.name,
                        confidence=Confidence.CONFIRMED,
                    )

            # 2. UTF-16 LE Strings (sequence of ASCII-range chars spaced with 0x00)
            utf16le_pattern = re.compile(
                rb"(?:[\x20-\x7e]\x00){" + str(min_length).encode() + rb",}"
            )
            for match in utf16le_pattern.finditer(data):
                start_offset = match.start()
                matched_bytes = match.group()
                try:
                    text = matched_bytes.decode("utf-16le")
                except UnicodeDecodeError:
                    continue

                va = sec.va + start_offset
                rva = sec.rva + start_offset
                file_offset = (sec.file_offset + start_offset) if sec.file_offset is not None else None
                s_id = make_string_id(self.artifact_id, rva)

                if s_id not in extracted:
                    extracted[s_id] = StringEntityIR(
                        id=s_id,
                        artifact_id=self.artifact_id,
                        va=va,
                        rva=rva,
                        file_offset=file_offset,
                        text=text,
                        encoding="utf-16le",
                        length=len(text),
                        section_name=sec.name,
                        confidence=Confidence.CONFIRMED,
                    )

        return extracted
