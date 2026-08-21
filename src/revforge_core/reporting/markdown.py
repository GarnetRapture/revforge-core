"""Markdown analysis report generation."""

from __future__ import annotations

from revforge_core.ir.models import AnalysisRun
from revforge_core.reporting.summary import generate_summary


def generate_markdown_report(run: AnalysisRun) -> str:
    """Generate a complete Markdown report for an analysis run."""
    summary = generate_summary(run)
    stats = summary["statistics"]

    lines = [
        f"# RevForge Analysis Report: `{run.artifact.path}`",
        "",
        "## 1. Binary Metadata",
        "",
        f"- **Artifact ID**: `{run.artifact.id}`",
        f"- **SHA-256**: `{run.artifact.sha256}`",
        f"- **File Size**: `{run.artifact.size:,} bytes`",
        f"- **Format**: `{run.format.value.upper()}`",
        f"- **Architecture**: `{run.architecture.family.value} ({run.architecture.bits}-bit, {run.architecture.endianness.value}-endian)`",
        f"- **Instruction Set**: `{run.architecture.instruction_set.value}`",
        f"- **Entry Point**: `{hex(run.entry_point)}`",
        f"- **Image Base**: `{hex(run.image_base)}`",
        "",
        "## 2. Analysis Statistics",
        "",
        "| Entity Category | Count |",
        "| :--- | :--- |",
        f"| Sections | {stats['sections_total']} ({stats['executable_sections']} executable) |",
        f"| Functions Recovered | {stats['functions']:,} |",
        f"| Basic Blocks | {stats['basic_blocks']:,} |",
        f"| Instructions Disassembled | {stats['instructions']:,} |",
        f"| Strings Extracted | {stats['strings']:,} |",
        f"| Typed Cross-References | {stats['references']:,} |",
        f"| Imported Symbols | {stats['imports']:,} |",
        f"| Exported Symbols | {stats['exports']:,} |",
        "",
        "## 3. Sections Overview",
        "",
        "| Name | VA | Raw Size | Virt Size | Permissions | Entropy |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for sec in run.sections:
        perms = ""
        perms += "R" if sec.is_readable else "-"
        perms += "W" if sec.is_writable else "-"
        perms += "X" if sec.is_executable else "-"
        lines.append(
            f"| `{sec.name}` | `0x{sec.va:X}` | `{sec.raw_size:,}` | `{sec.virtual_size:,}` | `{perms}` | `{sec.entropy:.2f}` |"
        )

    lines.append("")
    lines.append("## 4. Recovered Functions (Top 20)")
    lines.append("")
    lines.append("| Function Name | Entry VA | Size (Bytes) | Basic Blocks | Confidence |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")

    for func in list(run.functions.values())[:20]:
        lines.append(
            f"| `{func.name}` | `0x{func.entry_va:X}` | `{func.size_bytes:,}` | `{len(func.basic_block_ids)}` | `{func.confidence.value}` |"
        )

    lines.append("")
    lines.append("## 5. Extracted Strings Sample")
    lines.append("")
    lines.append("| Address | Encoding | Text |")
    lines.append("| :--- | :--- | :--- |")

    for s in list(run.strings.values())[:25]:
        clean_text = s.text.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `0x{s.va:X}` | `{s.encoding}` | `{clean_text}` |")

    lines.append("")
    lines.append("---")
    lines.append("*Generated automatically by RevForge Core.*")

    return "\n".join(lines)
