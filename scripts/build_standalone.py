"""Automated standalone executable build script for Linux (x86_64, ARM64) and Windows 10/11."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import subprocess
import sys


def build_binary() -> int:
    """Build single-file standalone executable using PyInstaller with all native dependencies."""
    project_root = Path(__file__).resolve().parent.parent
    dist_dir = project_root / "dist"
    build_dir = project_root / "build"
    src_dir = project_root / "src"

    system = platform.system().lower()
    machine = platform.machine().lower()
    if machine in ("amd64", "x86_64", "x64"):
        arch_tag = "x86_64"
    elif machine in ("arm64", "aarch64"):
        arch_tag = "arm64"
    else:
        arch_tag = machine

    exe_name = f"rfc-{system}-{arch_tag}" + (".exe" if system == "windows" else "")
    print(f"[*] Target Binary Name: {exe_name}")
    print(f"[*] Target OS: {system} | Architecture: {arch_tag}")

    # Build entry script path
    entry_script = src_dir / "revforge_core" / "cli" / "app.py"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--clean",
        "--name",
        exe_name,
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(build_dir),
        "--paths",
        str(src_dir),
        "--collect-all",
        "capstone",
        "--collect-all",
        "lief",
        "--collect-all",
        "textual",
        "--collect-all",
        "rich",
        "--collect-all",
        "pydantic",
        str(entry_script),
    ]

    print(f"[*] Executing PyInstaller command: {' '.join(cmd)}")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(src_dir)

    result = subprocess.run(cmd, cwd=str(project_root), env=env)
    if result.returncode == 0:
        output_file = dist_dir / exe_name
        print(f"\n[+] Build SUCCESS! Standalone binary created at: {output_file}")
        if output_file.exists():
            print(f"[+] Binary size: {output_file.stat().st_size:,} bytes")
    else:
        print(f"\n[-] Build FAILED with exit code {result.returncode}")

    return result.returncode


if __name__ == "__main__":
    sys.exit(build_binary())
