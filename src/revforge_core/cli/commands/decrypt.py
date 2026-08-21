"""CLI decrypt command for cryptographic artifact detection and stream recovery."""

from __future__ import annotations

from pathlib import Path
from typing import Optional
import typer

from revforge_core.cli.output import OutputFormatter, console
from revforge_core.crypto.decryptor import AutoDecryptor
from revforge_core.crypto.detector import CryptoDetector


def decrypt_command(
    target_path: str = typer.Argument(..., help="Path to binary file to scan and decrypt"),
    auto_brute: bool = typer.Option(True, "--auto/--no-auto", help="Attempt automated XOR and rotation recovery"),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON"),
) -> None:
    """Scan for cryptographic constants and automatically attempt stream decryption."""
    formatter = OutputFormatter(json_out)
    try:
        path = Path(target_path)
        if not path.exists() or not path.is_file():
            formatter.print_error(f"Target file not found: {path}")
            raise typer.Exit(1)

        raw_data = path.read_bytes()

        # 1. Scan Constants & Packed Regions
        detector = CryptoDetector(raw_data)
        findings = detector.scan_all()

        # 2. Automated Decryption Candidates
        decrypt_results = AutoDecryptor.auto_decrypt(raw_data[:4096]) if auto_brute else []

        if json_out:
            formatter.output({
                "file": str(path),
                "size_bytes": len(raw_data),
                "crypto_findings": [
                    {
                        "kind": f.kind.value,
                        "name": f.name,
                        "offset": hex(f.offset),
                        "size": f.size,
                        "confidence": f.confidence,
                        "description": f.description,
                    }
                    for f in findings
                ],
                "decryption_candidates": [
                    {
                        "algorithm": d.algorithm,
                        "key_hex": d.key.hex(),
                        "score": d.score,
                        "matched_pattern": d.matched_pattern,
                        "preview_hex": d.decrypted_data[:32].hex(),
                    }
                    for d in decrypt_results[:5]
                ],
            })
        else:
            console.print(f"[bold cyan]=== Cryptographic Analysis: {path.name} ===[/bold cyan]")
            
            if findings:
                table = OutputFormatter.create_table("Detected Cryptographic Primitives", ["Name", "Offset", "Confidence", "Description"])
                for f in findings:
                    table.add_row(f.name, f"0x{f.offset:X}", f"{f.confidence * 100:.0f}%", f.description)
                formatter.output(table)
            else:
                console.print("[dim]No standard cryptographic constants detected.[/dim]")

            if decrypt_results:
                d_table = OutputFormatter.create_table("Top Decryption Hypotheses", ["Algorithm", "Key (Hex)", "Score", "Matched Signature"])
                for d in decrypt_results[:5]:
                    d_table.add_row(d.algorithm, d.key.hex(), f"{d.score:.2f}", d.matched_pattern or "-")
                formatter.output(d_table)

    except Exception as e:
        formatter.print_error(f"Decryption scan failed: {e}")
        raise typer.Exit(1)
