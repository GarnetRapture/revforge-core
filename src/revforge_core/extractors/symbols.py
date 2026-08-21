"""Symbol extractor across PE, ELF, and Mach-O binaries."""

from __future__ import annotations

from typing import List

from revforge_core.binary.loader import BinaryLoader
from revforge_core.ir.identifiers import make_symbol_id
from revforge_core.ir.models import SymbolIR


class SymbolExtractor:
    """Extracts symbols from binary symbol and dynamic symbol tables."""

    def __init__(self, loader: BinaryLoader, artifact_id: str):
        self.loader = loader
        self.artifact_id = artifact_id

    def extract_symbols(self) -> List[SymbolIR]:
        symbols: List[SymbolIR] = []
        lief_bin = self.loader.binary

        if hasattr(lief_bin, "symbols"):
            for sym in lief_bin.symbols:
                name = sym.name
                if not name:
                    continue

                va = sym.value if hasattr(sym, "value") else 0
                if va < self.loader.image_base and va > 0:
                    va += self.loader.image_base
                rva = (
                    self.loader.address_space.va_to_rva(va)
                    if self.loader.address_space and va >= self.loader.image_base
                    else va
                )

                is_func = False
                if hasattr(sym, "type") and "FUNC" in str(sym.type):
                    is_func = True

                sym_id = make_symbol_id(self.artifact_id, rva, name)
                symbols.append(
                    SymbolIR(
                        id=sym_id,
                        artifact_id=self.artifact_id,
                        name=name,
                        va=va,
                        rva=rva,
                        size=sym.size if hasattr(sym, "size") else 0,
                        is_function=is_func,
                    )
                )

        return symbols
