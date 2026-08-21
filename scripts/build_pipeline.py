"""RevForge Core Comprehensive Multi-Platform Build Pipeline.

Supports:
- Standalone Binary Compilation (PyInstaller with C++ DLLs/SOs)
- Python Wheel & sdist packaging
- Release Archive (.zip / .tar.gz) and SHA-256 Checksum generation
- Automated Post-Build Verification
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = PROJECT_ROOT / "dist"
BUILD_DIR = PROJECT_ROOT / "build"
SRC_DIR = PROJECT_ROOT / "src"
SPEC_FILE = PROJECT_ROOT / "rfc.spec"


def get_platform_tag() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if machine in ("amd64", "x86_64", "x64"):
        arch = "x86_64"
    elif machine in ("arm64", "aarch64"):
        arch = "arm64"
    else:
        arch = machine
    return f"{system}-{arch}"


def clean_build_artifacts() -> None:
    print("[*] Cleaning build artifacts...")
    for p in (DIST_DIR, BUILD_DIR):
        if p.exists():
            shutil.rmtree(p)
            print(f"    Removed: {p}")
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)


def build_standalone_binary(clean: bool = True) -> Path:
    """Compile single-file standalone executable via PyInstaller."""
    if clean:
        clean_build_artifacts()

    plat_tag = get_platform_tag()
    ext = ".exe" if "windows" in plat_tag else ""
    target_name = f"rfc-{plat_tag}{ext}"
    output_path = DIST_DIR / target_name

    print(f"\n[+] Compiling standalone binary for: {plat_tag}")
    print(f"    Target output: {output_path}")

    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--clean",
        "--distpath",
        str(DIST_DIR),
        "--workpath",
        str(BUILD_DIR),
        str(SPEC_FILE),
    ]

    print(f"    Running: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(PROJECT_ROOT), env=env)
    if res.returncode != 0:
        print(f"[-] PyInstaller build failed with exit code {res.returncode}")
        sys.exit(res.returncode)

    # Rename default 'rfc' / 'rfc.exe' to platform-tagged name
    default_output = DIST_DIR / ("rfc.exe" if ext else "rfc")
    if default_output.exists() and default_output != output_path:
        if output_path.exists():
            output_path.unlink()
        default_output.rename(output_path)

    if not output_path.exists():
        print(f"[-] Expected binary not found: {output_path}")
        sys.exit(1)

    print(f"[+] Build SUCCESS: {output_path} ({output_path.stat().st_size:,} bytes)")
    return output_path


def build_wheel_package() -> None:
    """Build standard python wheel and sdist packages."""
    print("\n[+] Building Python Wheel & sdist package via uv/hatchling...")
    cmd = ["uv", "build"]
    res = subprocess.run(cmd, cwd=str(PROJECT_ROOT))
    if res.returncode != 0:
        print(f"[-] Wheel build failed with code {res.returncode}")
    else:
        print("[+] Wheel & sdist build SUCCESS!")


def generate_release_archive(binary_path: Path) -> Path:
    """Package binary into a release archive with SHA-256 checksum."""
    plat_tag = get_platform_tag()
    version = "0.1.0"
    
    if "windows" in plat_tag:
        archive_name = f"rfc-v{version}-{plat_tag}.zip"
        archive_path = DIST_DIR / archive_name
        print(f"\n[+] Creating ZIP release package: {archive_path}")
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(binary_path, arcname=binary_path.name)
            zf.write(PROJECT_ROOT / "README.md", arcname="README.md")
    else:
        archive_name = f"rfc-v{version}-{plat_tag}.tar.gz"
        archive_path = DIST_DIR / archive_name
        print(f"\n[+] Creating TarGz release package: {archive_path}")
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(binary_path, arcname=binary_path.name)
            tf.add(PROJECT_ROOT / "README.md", arcname="README.md")

    # Generate SHA-256
    sha256 = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    checksum_path = DIST_DIR / f"{archive_name}.sha256"
    checksum_path.write_text(f"{sha256}  {archive_name}\n", encoding="utf-8")
    print(f"[+] SHA-256 Checksum ({archive_name}): {sha256}")
    return archive_path


def verify_compiled_binary(binary_path: Path) -> None:
    """Execute smoke tests on the standalone compiled binary."""
    print(f"\n[+] Verifying compiled binary execution: {binary_path}")
    
    # 1. Test --help
    print("    [1/3] Testing: rfc --help")
    res = subprocess.run([str(binary_path), "--help"], capture_output=True, text=True)
    if res.returncode != 0 or "RevForge Core" not in res.stdout:
        print(f"[-] Verification failed on --help. Output:\n{res.stdout}\n{res.stderr}")
        sys.exit(1)
    print("          [PASS] --help output verified.")

    # 2. Test identify on sample fixture
    sample_pe = PROJECT_ROOT / "tests" / "fixtures" / "pe_x86_64" / "sample.exe"
    if sample_pe.exists():
        print(f"    [2/3] Testing: rfc identify {sample_pe.name}")
        res = subprocess.run([str(binary_path), "identify", str(sample_pe)], capture_output=True, text=True)
        if res.returncode != 0 or "PE" not in res.stdout:
            print(f"[-] Verification failed on identify. Output:\n{res.stdout}\n{res.stderr}")
            sys.exit(1)
        print("          [PASS] identify command verified.")

    # 3. Test decrypt on sample fixture
    if sample_pe.exists():
        print(f"    [3/3] Testing: rfc decrypt {sample_pe.name}")
        res = subprocess.run([str(binary_path), "decrypt", str(sample_pe)], capture_output=True, text=True)
        if res.returncode != 0:
            print(f"[-] Verification failed on decrypt. Output:\n{res.stdout}\n{res.stderr}")
            sys.exit(1)
        print("          [PASS] decrypt command verified.")

    print("\n[+] ALL COMPILED BINARY SMOKE TESTS PASSED SUCCESSFULLY!")


def main() -> None:
    parser = argparse.ArgumentParser(description="RevForge Core Multi-Platform Build Pipeline")
    parser.add_argument("--all", action="store_true", help="Run full pipeline: clean, build, test, package")
    parser.add_argument("--binary", action="store_true", help="Compile standalone single-file binary")
    parser.add_argument("--wheel", action="store_true", help="Build Python wheel package")
    parser.add_argument("--verify", action="store_true", help="Run smoke test on compiled binary")
    parser.add_argument("--package", action="store_true", help="Create release archive and sha256 checksum")
    parser.add_argument("--no-clean", action="store_true", help="Do not clean build directory before build")

    args = parser.parse_args()

    if len(sys.argv) == 1 or args.all:
        clean = not args.no_clean
        bin_path = build_standalone_binary(clean=clean)
        verify_compiled_binary(bin_path)
        build_wheel_package()
        generate_release_archive(bin_path)
        print("\n==================================================")
        print("[+] REVFORGE CORE FULL BUILD PIPELINE COMPLETE!")
        print("==================================================")
        return

    if args.binary:
        bin_path = build_standalone_binary(clean=not args.no_clean)
        if args.verify:
            verify_compiled_binary(bin_path)
        if args.package:
            generate_release_archive(bin_path)

    if args.wheel:
        build_wheel_package()


if __name__ == "__main__":
    main()
