"""Relocation table extractor for PE, ELF, and Mach-O."""

from __future__ import annotations

from typing import List

from revforge_core.binary.loader import BinaryLoader
from revforge_core.ir.models import RelocationIR


class RelocationExtractor:
    """Extracts relocations and dynamic fixup entries."""

    def __init__(self, loader: BinaryLoader, artifact_id: str):
        self.loader = loader
        self.artifact_id = artifact_id

    def extract_relocations(self) -> List[RelocationIR]:
        relocations: List[RelocationIR] = []
        lief_bin = self.loader.binary

        if hasattr(lief_bin, "relocations"):
            for i, reloc in enumerate(lief_bin.relocations):
                va = getattr(reloc, "address", getattr(reloc, "virtual_address", 0))
                if va < self.loader.image_base and va > 0:
                    va += self.loader.image_base

                rva = (
                    self.loader.address_space.va_to_rva(va)
                    if self.loader.address_space and va >= self.loader.image_base
                    else va
                )

                reloc_id = f"reloc:{self.artifact_id}:0x{rva:X}:{i}"
                relocations.append(
                    RelocationIR(
                        id=reloc_id,
                        artifact_id=self.artifact_id,
                        va=va,
                        rva=rva,
                        reloc_type=str(reloc.type) if hasattr(reloc, "type") else "GENERIC",
                        target_symbol=reloc.symbol.name if hasattr(reloc, "symbol") and reloc.symbol else None,
                    )
                )

        return relocations
