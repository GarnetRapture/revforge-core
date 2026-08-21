"""Import table and dependency extractor across executable formats."""

from __future__ import annotations

from typing import List

from revforge_core.binary.loader import BinaryLoader
from revforge_core.ir.identifiers import make_import_id
from revforge_core.ir.models import ImportIR


class ImportExtractor:
    """Extracts imported symbols and library dependencies."""

    def __init__(self, loader: BinaryLoader, artifact_id: str):
        self.loader = loader
        self.artifact_id = artifact_id

    def extract_imports(self) -> List[ImportIR]:
        imports: List[ImportIR] = []
        lief_bin = self.loader.binary

        if hasattr(lief_bin, "imports"):
            for imp_lib in lief_bin.imports:
                lib_name = imp_lib.name if hasattr(imp_lib, "name") else "unknown"
                if hasattr(imp_lib, "entries"):
                    for entry in imp_lib.entries:
                        sym_name = entry.name if hasattr(entry, "name") and entry.name else f"ord_{entry.data}"
                        iat_va = entry.iat_address if hasattr(entry, "iat_address") else None
                        iat_rva = (
                            self.loader.address_space.va_to_rva(iat_va)
                            if self.loader.address_space and iat_va is not None and iat_va >= self.loader.image_base
                            else iat_va
                        )

                        imp_id = make_import_id(self.artifact_id, lib_name, sym_name)
                        imports.append(
                            ImportIR(
                                id=imp_id,
                                artifact_id=self.artifact_id,
                                module_name=lib_name,
                                symbol_name=sym_name,
                                iat_va=iat_va,
                                iat_rva=iat_rva,
                            )
                        )
                elif hasattr(imp_lib, "name"):
                    # ELF dynamic library dependency without explicit symbol list
                    imp_id = make_import_id(self.artifact_id, lib_name, "*")
                    imports.append(
                        ImportIR(
                            id=imp_id,
                            artifact_id=self.artifact_id,
                            module_name=lib_name,
                            symbol_name="*",
                        )
                    )

        return imports
