"""Tests for binary identification across PE, ELF, and Mach-O fixtures."""

from pathlib import Path
import pytest

from revforge_core.binary.types import ArchitectureFamily, BinaryFormat
from revforge_core.core.errors import CorruptBinaryError, UnsupportedFormatError
from revforge_core.core.orchestrator import AnalysisOrchestrator

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    "subpath,expected_format,expected_arch,expected_bits",
    [
        ("pe_x86/sample.exe", BinaryFormat.PE, ArchitectureFamily.X86, 32),
        ("pe_x86_64/sample.exe", BinaryFormat.PE, ArchitectureFamily.X86, 64),
        ("pe_arm64/sample.exe", BinaryFormat.PE, ArchitectureFamily.ARM, 64),
        ("elf_x86/sample", BinaryFormat.ELF, ArchitectureFamily.X86, 32),
        ("elf_x86_64/sample", BinaryFormat.ELF, ArchitectureFamily.X86, 64),
        ("elf_arm/sample", BinaryFormat.ELF, ArchitectureFamily.ARM, 32),
        ("elf_arm64/sample", BinaryFormat.ELF, ArchitectureFamily.ARM, 64),
        ("macho_x86_64/sample", BinaryFormat.MACHO, ArchitectureFamily.X86, 64),
        ("macho_arm64/sample", BinaryFormat.MACHO, ArchitectureFamily.ARM, 64),
    ],
)
def test_identification_supported_fixtures(
    subpath: str,
    expected_format: BinaryFormat,
    expected_arch: ArchitectureFamily,
    expected_bits: int,
):
    target_path = FIXTURES_DIR / subpath
    assert target_path.exists(), f"Fixture missing: {target_path}"

    orch = AnalysisOrchestrator(target_path)
    report = orch.identify()

    assert report.format == expected_format
    assert report.architecture.family == expected_arch
    assert report.architecture.bits == expected_bits
    assert report.artifact.size > 0
    assert len(report.artifact.sha256) == 64
    assert len(report.evidence) > 0


def test_identification_unsupported_format():
    target = FIXTURES_DIR / "unsupported/plain.txt"
    orch = AnalysisOrchestrator(target)
    with pytest.raises(UnsupportedFormatError):
        orch.identify()


def test_identification_truncated_malformed():
    target = FIXTURES_DIR / "malformed/truncated.elf"
    orch = AnalysisOrchestrator(target)
    # Either parsed with warning or raised as CorruptBinaryError
    try:
        report = orch.identify()
        assert report.format == BinaryFormat.ELF
    except (CorruptBinaryError, UnsupportedFormatError):
        pass
