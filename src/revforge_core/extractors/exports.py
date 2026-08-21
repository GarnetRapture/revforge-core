"""Export table extractor for PE, ELF, and Mach-O."""

from __future__ import annotations

from typing import List

from revforge_core.binary.loader import BinaryLoader
from revforge_core.ir.identifiers import make_export_id
from revforge_core.ir.models import ExportIR


class ExportExtractor:
    """Extracts exported functions and symbols from the binary."""

    def __init__(self, loader: BinaryLoader, artifact_id: str):
        self.loader = loader
        self.artifact_id = artifact_id

    def extract_exports(self) -> List[ExportIR]:
        exports: List[ExportIR] = []
        lief_bin = self.loader.binary

        if hasattr(lief_bin, "get_export") and lief_bin.get_export():
            exp_table = lief_bin.get_export()
            if hasattr(exp_table, "entries"):
                for entry in exp_table.entries:
                    rva = entry.address
                    va = self.loader.image_base + rva
                    name = entry.name if hasattr(entry, "name") else None
                    ordinal = entry.ordinal if hasattr(entry, "ordinal") else None

                    exp_id = make_export_id(self.artifact_id, name or ordinal or "exp", rva)
                    exports.append(
                        ExportIR(
                            id=exp_id,
                            artifact_id=self.artifact_id,
                            name=name,
                            ordinal=ordinal,
                            va=va,
                            rva=rva,
                            forwarder=entry.forwarder if hasattr(entry, "forwarder") else None,
                        )
                    )
        elif hasattr(lief_bin, "exported_symbols"):
            for sym in lief_bin.exported_symbols:
                name = sym.name
                va = sym.value
                if va < self.loader.image_base and va > 0:
                    va += self.loader.image_base
                rva = (
                    self.loader.address_space.va_to_rva(va)
                    if self.loader.address_space and va >= self.loader.image_base
                    else va
                )

                exp_id = make_export_id(self.artifact_id, name, rva)
                exports.append(
                    ExportIR(
                        id=exp_id,
                        artifact_id=self.artifact_id,
                        name=name,
                        va=va,
                        rva=rva,
                    )
                )

        return exports
