"""Universal Reverse Engineering Pipeline Orchestrator.

Drives the end-to-end analysis lifecycle:
1. Probe & identify format and architecture
2. Map binary into virtual address space
3. Extract metadata, symbols, imports, exports, relocations
4. Seed and recover functions, basic blocks, and CFGs via recursive descent
5. Extract multi-encoding strings
6. Extract and build typed cross-references (XREFs)
7. Normalize into Canonical IR and persist to Workspace (SQLite + JSONL)
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Set

from revforge_core.binary.disassembler import FastDisassembler
from revforge_core.binary.functions import FunctionRecoveryEngine
from revforge_core.binary.image import Artifact, IdentificationReport
from revforge_core.binary.loader import BinaryLoader
from revforge_core.binary.xrefs import XrefEngine
from revforge_core.core.config import AnalysisConfig
from revforge_core.core.workspace import Workspace
from revforge_core.extractors.exports import ExportExtractor
from revforge_core.extractors.imports import ImportExtractor
from revforge_core.extractors.relocations import RelocationExtractor
from revforge_core.extractors.strings import StringExtractor
from revforge_core.extractors.symbols import SymbolExtractor
from revforge_core.ir.identifiers import (
    make_section_id,
    make_segment_id,
)
from revforge_core.ir.models import (
    AnalysisRun,
    ArtifactIR,
    SectionIR,
    SegmentIR,
)
from revforge_core.plugins.registry import PluginRegistry


class AnalysisOrchestrator:
    """Orchestrates end-to-end binary analysis into normalized IR and workspaces."""

    def __init__(
        self,
        filepath: str | Path,
        config: Optional[AnalysisConfig] = None,
        registry: Optional[PluginRegistry] = None,
    ):
        self.path = Path(filepath)
        self.config = config or AnalysisConfig()
        self.registry = registry or PluginRegistry()

        self.artifact = Artifact.from_path(self.path)
        self.report: Optional[IdentificationReport] = None
        self.loader: Optional[BinaryLoader] = None
        self.analysis_run: Optional[AnalysisRun] = None
        self.errors: List[str] = []

    def identify(self) -> IdentificationReport:
        """Probe registered format parsers and return identification report with evidence."""
        header = self.path.read_bytes()[:4096]
        parser = self.registry.select_parser(self.artifact, header)
        self.report = parser.identify(self.artifact, header)
        return self.report

    def analyze(self, out_dir: Optional[Path | str] = None) -> Workspace:
        """Execute the full reverse engineering pipeline and persist results to workspace."""
        if self.report is None:
            self.identify()

        assert self.report is not None

        # 1. Map Binary Memory
        self.loader = BinaryLoader(self.path, self.report)
        artifact_id = self.artifact.id

        # 2. Extract Sections & Segments into IR
        sections_ir: List[SectionIR] = []
        for sec in self.loader.sections.values():
            sec_id = make_section_id(artifact_id, sec.rva, sec.name)
            sections_ir.append(
                SectionIR(
                    id=sec_id,
                    artifact_id=artifact_id,
                    name=sec.name,
                    va=sec.va,
                    rva=sec.rva,
                    file_offset=sec.file_offset,
                    raw_size=sec.raw_size,
                    virtual_size=sec.virtual_size,
                    is_executable=sec.is_executable,
                    is_readable=sec.is_readable,
                    is_writable=sec.is_writable,
                    alignment=sec.alignment,
                    entropy=sec.entropy,
                    segment_name=sec.segment_name,
                )
            )

        segments_ir: List[SegmentIR] = []
        # Segments from LIEF if present
        if hasattr(self.loader.binary, "segments"):
            for seg in self.loader.binary.segments:
                seg_id = make_segment_id(artifact_id, seg.virtual_address if hasattr(seg, "virtual_address") else 0)
                segments_ir.append(
                    SegmentIR(
                        id=seg_id,
                        artifact_id=artifact_id,
                        name=seg.name if hasattr(seg, "name") else "seg",
                        va=seg.virtual_address if hasattr(seg, "virtual_address") else 0,
                        virtual_size=seg.virtual_size if hasattr(seg, "virtual_size") else 0,
                        file_offset=seg.file_offset if hasattr(seg, "file_offset") else 0,
                        file_size=seg.physical_size if hasattr(seg, "physical_size") else 0,
                        is_executable=bool(int(seg.flags) & 1) if hasattr(seg, "flags") else False,
                    )
                )


        # 3. Extract Symbols, Imports, Exports, Relocations
        sym_extractor = SymbolExtractor(self.loader, artifact_id)
        symbols = sym_extractor.extract_symbols()

        imp_extractor = ImportExtractor(self.loader, artifact_id)
        imports = imp_extractor.extract_imports()

        exp_extractor = ExportExtractor(self.loader, artifact_id)
        exports = exp_extractor.extract_exports()

        reloc_extractor = RelocationExtractor(self.loader, artifact_id)
        relocations = reloc_extractor.extract_relocations()

        # 4. Gather Function Seeds
        seeds: Set[int] = set()
        if self.report.entry_point > 0:
            seeds.add(self.report.entry_point)

        for sec in self.loader.sections.values():
            if sec.is_executable and sec.va > 0:
                seeds.add(sec.va)

        for exp in exports:
            if exp.va > 0:
                seeds.add(exp.va)


        for sym in symbols:
            if sym.is_function and sym.va > 0:
                seeds.add(sym.va)

        for custom_seed in self.config.custom_seeds:
            seeds.add(custom_seed)

        symbol_names: Dict[int, str] = {s.va: s.name for s in symbols if s.va > 0}
        for exp in exports:
            if exp.name and exp.va > 0:
                symbol_names[exp.va] = exp.name

        # 5. Disassemble and Recover Functions & CFGs
        disasm = FastDisassembler(self.loader, self.report.architecture, artifact_id)
        func_engine = FunctionRecoveryEngine(self.loader, self.report.architecture, disasm, artifact_id)
        functions, basic_blocks, instructions = func_engine.recover(seeds, symbol_names)

        # 6. Extract Strings
        str_extractor = StringExtractor(self.loader, artifact_id)
        strings = str_extractor.extract_strings(
            min_length=self.config.min_string_length,
            include_executable=self.config.include_executable_strings,
        )

        # 7. Extract Typed Cross-References (XREFs)
        xref_engine = XrefEngine(self.report.architecture, artifact_id, loader=self.loader)

        references = xref_engine.extract_xrefs(
            instructions=instructions,
            functions=functions,
            strings=strings,
            imports=imports,
            exports=exports,
            symbols=symbols,
        )

        # 8. Assemble AnalysisRun IR
        artifact_ir = ArtifactIR(
            id=artifact_id,
            sha256=self.artifact.sha256,
            size=self.artifact.size,
            path=str(self.artifact.path),
        )

        self.analysis_run = AnalysisRun(
            artifact=artifact_ir,
            format=self.report.format,
            architecture=self.report.architecture,
            entry_point=self.report.entry_point,
            image_base=self.report.image_base,
            sections=sections_ir,
            segments=segments_ir,
            symbols=symbols,
            imports=imports,
            exports=exports,
            relocations=relocations,
            functions=functions,
            basic_blocks=basic_blocks,
            instructions=instructions,
            strings=strings,
            references=references,
            evidence=list(self.report.evidence),
            errors=self.errors,
        )

        # 9. Persist to Workspace
        if out_dir is None:
            out_dir = Path(".revforge") / self.artifact.sha256[:16]
        else:
            out_dir = Path(out_dir)

        workspace = Workspace.create(out_dir, self.analysis_run)
        return workspace

