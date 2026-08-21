"""Deterministic test fixture generator for RevForge Core.

Produces real, spec-conformant binaries used by the identification tests.

PE fixtures are compiled from ``fixture_source.c`` with a host toolchain when one
is available. ELF and Mach-O fixtures are emitted byte-by-byte from their
published on-disk layouts, because no cross toolchain is assumed to exist on the
development host. Every emitted file carries genuine machine code for its target
architecture so that disassembly backends can be exercised against it.

Run with::

    uv run python tests/fixtures/build_fixtures.py
"""

from __future__ import annotations

import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path

FIXTURE_ROOT = Path(__file__).resolve().parent

# --------------------------------------------------------------------------- #
# Machine code payloads
# --------------------------------------------------------------------------- #

# push rbp; mov rbp, rsp; mov eax, 0x2a; pop rbp; ret
CODE_X86_64 = bytes.fromhex("554889e5b82a0000005dc3")

# push ebp; mov ebp, esp; mov eax, 0x2a; pop ebp; ret
CODE_X86_32 = bytes.fromhex("5589e5b82a0000005dc3")

# sub sp, sp, #0x10; mov w0, #0x2a; add sp, sp, #0x10; ret
CODE_ARM64 = struct.pack("<4I", 0xD10043FF, 0x52800540, 0x910043FF, 0xD65F03C0)

# sub sp, sp, #0x10; mov r0, #0x2a; add sp, sp, #0x10; bx lr
CODE_ARM32 = struct.pack("<4I", 0xE24DD010, 0xE3A0002A, 0xE28DD010, 0xE12FFF1E)

# li a0, 42; ret  -- used only by the unsupported-architecture fixture, so that
# the file's code matches the architecture its header declares.
CODE_RISCV64 = struct.pack("<2I", 0x02A00513, 0x00008067)


# --------------------------------------------------------------------------- #
# ELF emission
# --------------------------------------------------------------------------- #

ELF_CLASS_64 = 2
ELF_CLASS_32 = 1
ELF_DATA_LSB = 1
ELF_DATA_MSB = 2
ELF_TYPE_EXEC = 2
ELF_VERSION_CURRENT = 1

ELF_MACHINE_386 = 3
ELF_MACHINE_ARM = 40
ELF_MACHINE_X86_64 = 62
ELF_MACHINE_AARCH64 = 183
ELF_MACHINE_RISCV = 243

PT_LOAD = 1
PF_X = 1
PF_R = 4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

_ELF_TEXT_FILE_OFFSET = 0x1000

# (ehsize, phentsize, shentsize) per ELF class.
_ELF_SIZES = {
    32: (52, 32, 40),
    64: (64, 56, 64),
}


@dataclass(frozen=True)
class ElfTarget:
    """Description of one ELF fixture to emit."""

    machine: int
    code: bytes
    image_base: int
    bits: int = 64
    endianness: str = "little"


def build_elf(target: ElfTarget) -> bytes:
    """Emit a minimal but valid ELF executable with one PT_LOAD text segment.

    Handles both ELF32 and ELF64 because the two classes differ in field widths
    and in program-header field order, not in overall structure.
    """
    if target.bits not in _ELF_SIZES:
        raise ValueError(f"unsupported ELF class: {target.bits}")

    endian = "<" if target.endianness == "little" else ">"
    elf_data = ELF_DATA_LSB if target.endianness == "little" else ELF_DATA_MSB
    elf_class = ELF_CLASS_64 if target.bits == 64 else ELF_CLASS_32
    ehsize, phentsize, shentsize = _ELF_SIZES[target.bits]
    word = "Q" if target.bits == 64 else "I"
    align_mask = 7 if target.bits == 64 else 3

    shstrtab = b"\x00.text\x00.shstrtab\x00"
    name_text = shstrtab.index(b".text")
    name_shstrtab = shstrtab.index(b".shstrtab")

    text_vaddr = target.image_base + _ELF_TEXT_FILE_OFFSET
    text_size = len(target.code)
    mapped_size = _ELF_TEXT_FILE_OFFSET + text_size

    shstrtab_offset = _ELF_TEXT_FILE_OFFSET + text_size
    section_header_offset = shstrtab_offset + len(shstrtab)
    section_header_offset = (section_header_offset + align_mask) & ~align_mask

    identity = struct.pack(
        "<4sBBBBB7s",
        b"\x7fELF",
        elf_class,
        elf_data,
        ELF_VERSION_CURRENT,
        0,  # ELFOSABI_NONE
        0,  # ABI version
        b"\x00" * 7,
    )

    header = identity + struct.pack(
        endian + f"HHI{word}{word}{word}IHHHHHH",
        ELF_TYPE_EXEC,
        target.machine,
        ELF_VERSION_CURRENT,
        text_vaddr,  # e_entry
        ehsize,  # e_phoff
        section_header_offset,  # e_shoff
        0,  # e_flags
        ehsize,
        phentsize,
        1,  # e_phnum
        shentsize,
        3,  # e_shnum: NULL, .text, .shstrtab
        2,  # e_shstrndx
    )

    if target.bits == 64:
        program_header = struct.pack(
            endian + "IIQQQQQQ",
            PT_LOAD,
            PF_R | PF_X,
            0,  # p_offset: map from file start so headers stay addressable
            target.image_base,
            target.image_base,
            mapped_size,  # p_filesz
            mapped_size,  # p_memsz
            0x1000,  # p_align
        )
    else:
        # ELF32 places p_flags after p_memsz, unlike ELF64.
        program_header = struct.pack(
            endian + "IIIIIIII",
            PT_LOAD,
            0,  # p_offset
            target.image_base,
            target.image_base,
            mapped_size,  # p_filesz
            mapped_size,  # p_memsz
            PF_R | PF_X,
            0x1000,  # p_align
        )

    def section_header(
        name: int,
        sh_type: int,
        flags: int,
        addr: int,
        offset: int,
        size: int,
        align: int,
    ) -> bytes:
        return struct.pack(
            endian + f"II{word}{word}{word}{word}II{word}{word}",
            name,
            sh_type,
            flags,
            addr,
            offset,
            size,
            0,  # sh_link
            0,  # sh_info
            align,
            0,  # sh_entsize
        )

    section_headers = b"".join(
        [
            section_header(0, SHT_NULL, 0, 0, 0, 0, 0),
            section_header(
                name_text,
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                text_vaddr,
                _ELF_TEXT_FILE_OFFSET,
                text_size,
                16,
            ),
            section_header(
                name_shstrtab,
                SHT_STRTAB,
                0,
                0,
                shstrtab_offset,
                len(shstrtab),
                1,
            ),
        ]
    )

    image = bytearray()
    image += header
    image += program_header
    image += b"\x00" * (_ELF_TEXT_FILE_OFFSET - len(image))
    image += target.code
    image += shstrtab
    image += b"\x00" * (section_header_offset - len(image))
    image += section_headers
    return bytes(image)


# --------------------------------------------------------------------------- #
# Mach-O emission
# --------------------------------------------------------------------------- #

MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
MH_NOUNDEFS = 0x1

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPE_X86 = 7
CPU_TYPE_ARM = 12
CPU_TYPE_X86_64 = CPU_TYPE_X86 | CPU_ARCH_ABI64
CPU_TYPE_ARM64 = CPU_TYPE_ARM | CPU_ARCH_ABI64

LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028

VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

_MACHO_HEADER_SIZE = 32
_MACHO_SEGMENT_CMD_SIZE = 72
_MACHO_SECTION_SIZE = 80
_MACHO_MAIN_CMD_SIZE = 24
_MACHO_TEXT_FILE_OFFSET = 0x1000


@dataclass(frozen=True)
class MachOTarget:
    """Description of one Mach-O fixture to emit."""

    cpu_type: int
    cpu_subtype: int
    code: bytes
    image_base: int


def build_macho64(target: MachOTarget) -> bytes:
    """Emit a minimal but valid 64-bit Mach-O executable."""
    text_size = len(target.code)
    vm_size = (_MACHO_TEXT_FILE_OFFSET + text_size + 0x3FFF) & ~0x3FFF
    file_size = _MACHO_TEXT_FILE_OFFSET + text_size
    entry_offset = _MACHO_TEXT_FILE_OFFSET

    pagezero = struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        _MACHO_SEGMENT_CMD_SIZE,
        b"__PAGEZERO",
        0,  # vmaddr
        target.image_base,  # vmsize
        0,  # fileoff
        0,  # filesize
        0,  # maxprot
        0,  # initprot
        0,  # nsects
        0,  # flags
    )

    text_segment = struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64,
        _MACHO_SEGMENT_CMD_SIZE + _MACHO_SECTION_SIZE,
        b"__TEXT",
        target.image_base,
        vm_size,
        0,  # fileoff: the segment maps the headers too
        file_size,
        VM_PROT_READ | VM_PROT_EXECUTE,  # maxprot
        VM_PROT_READ | VM_PROT_EXECUTE,  # initprot
        1,  # nsects
        0,  # flags
    )

    text_section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text",
        b"__TEXT",
        target.image_base + _MACHO_TEXT_FILE_OFFSET,
        text_size,
        _MACHO_TEXT_FILE_OFFSET,
        4,  # align: 2**4
        0,  # reloff
        0,  # nreloc
        S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
        0,  # reserved1
        0,  # reserved2
        0,  # reserved3
    )

    main_command = struct.pack(
        "<IIQQ",
        LC_MAIN,
        _MACHO_MAIN_CMD_SIZE,
        entry_offset,
        0,  # stacksize
    )

    load_commands = pagezero + text_segment + text_section + main_command

    header = struct.pack(
        "<IiiIIIII",
        MH_MAGIC_64,
        target.cpu_type,
        target.cpu_subtype,
        MH_EXECUTE,
        3,  # ncmds
        len(load_commands),
        MH_NOUNDEFS,
        0,  # reserved
    )

    image = bytearray()
    image += header
    image += load_commands
    image += b"\x00" * (_MACHO_TEXT_FILE_OFFSET - len(image))
    image += target.code
    return bytes(image)


# --------------------------------------------------------------------------- #
# PE emission
# --------------------------------------------------------------------------- #

PE_MACHINE_I386 = 0x014C
PE_MACHINE_AMD64 = 0x8664
PE_MACHINE_ARMNT = 0x01C4
PE_MACHINE_ARM64 = 0xAA64

PE_MAGIC_PE32 = 0x010B
PE_MAGIC_PE32_PLUS = 0x020B

IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
IMAGE_FILE_32BIT_MACHINE = 0x0100

IMAGE_SUBSYSTEM_WINDOWS_CUI = 3

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000

_PE_FILE_ALIGNMENT = 0x200
_PE_SECTION_ALIGNMENT = 0x1000
_PE_TEXT_RVA = 0x1000
_PE_TEXT_RAW_OFFSET = 0x200
_PE_NUMBER_OF_DIRECTORIES = 16

_PE_DOS_HEADER_SIZE = 64

_PE_DOS_STUB = (
    b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
    b"This program cannot be run in DOS mode.\r\r\n$"
)

# The PE signature follows the DOS stub, aligned to 8 bytes as linkers emit it.
_PE_LFANEW = (_PE_DOS_HEADER_SIZE + len(_PE_DOS_STUB) + 7) & ~7


@dataclass(frozen=True)
class PeTarget:
    """Description of one PE fixture to emit."""

    machine: int
    code: bytes
    image_base: int
    bits: int = 64


def build_pe(target: PeTarget) -> bytes:
    """Emit a minimal but valid PE executable carrying a single .text section.

    Covers PE32 and PE32+, which differ in the optional header: PE32+ drops
    BaseOfData and widens ImageBase and the four stack/heap fields to 64 bits.
    """
    if target.bits not in (32, 64):
        raise ValueError(f"unsupported PE class: {target.bits}")

    is_plus = target.bits == 64
    text_size = len(target.code)
    raw_text_size = (text_size + _PE_FILE_ALIGNMENT - 1) & ~(_PE_FILE_ALIGNMENT - 1)
    size_of_image = _PE_TEXT_RVA + (
        (text_size + _PE_SECTION_ALIGNMENT - 1) & ~(_PE_SECTION_ALIGNMENT - 1)
    )

    dos_header = struct.pack(
        "<2s13H8s2H20sI",
        b"MZ",  # e_magic
        0x90,  # e_cblp
        0x03,  # e_cp
        0,  # e_crlc
        0x04,  # e_cparhdr
        0,  # e_minalloc
        0xFFFF,  # e_maxalloc
        0,  # e_ss
        0xB8,  # e_sp
        0,  # e_csum
        0,  # e_ip
        0,  # e_cs
        0x40,  # e_lfarlc
        0,  # e_ovno
        b"\x00" * 8,  # e_res
        0,  # e_oemid
        0,  # e_oeminfo
        b"\x00" * 20,  # e_res2
        _PE_LFANEW,
    )
    if len(dos_header) != _PE_DOS_HEADER_SIZE:
        raise RuntimeError(f"DOS header is {len(dos_header)} bytes, expected 64")

    characteristics = IMAGE_FILE_EXECUTABLE_IMAGE
    characteristics |= IMAGE_FILE_LARGE_ADDRESS_AWARE if is_plus else IMAGE_FILE_32BIT_MACHINE

    # PE32+ standard fields are 24 bytes (no BaseOfData) with 88 windows-specific
    # bytes; PE32 is 28 + 68. Both then carry the same 16 data directories.
    optional_header_size = (112 if is_plus else 96) + _PE_NUMBER_OF_DIRECTORIES * 8

    coff_header = struct.pack(
        "<HHIIIHH",
        target.machine,
        1,  # NumberOfSections
        0,  # TimeDateStamp: pinned for reproducible fixtures
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        optional_header_size,
        characteristics,
    )

    standard_fields = struct.pack(
        "<HBBIIIII",
        PE_MAGIC_PE32_PLUS if is_plus else PE_MAGIC_PE32,
        0,  # MajorLinkerVersion
        0,  # MinorLinkerVersion
        raw_text_size,  # SizeOfCode
        0,  # SizeOfInitializedData
        0,  # SizeOfUninitializedData
        _PE_TEXT_RVA,  # AddressOfEntryPoint
        _PE_TEXT_RVA,  # BaseOfCode
    )
    if not is_plus:
        # PE32 keeps BaseOfData; PE32+ removes it entirely.
        standard_fields += struct.pack("<I", size_of_image)

    address_word = "Q" if is_plus else "I"
    windows_fields = struct.pack(
        f"<{address_word}IIHHHHHHIIIIHH{address_word}{address_word}{address_word}{address_word}II",
        target.image_base,
        _PE_SECTION_ALIGNMENT,
        _PE_FILE_ALIGNMENT,
        6,  # MajorOperatingSystemVersion
        0,  # MinorOperatingSystemVersion
        0,  # MajorImageVersion
        0,  # MinorImageVersion
        6,  # MajorSubsystemVersion
        0,  # MinorSubsystemVersion
        0,  # Win32VersionValue
        size_of_image,
        _PE_FILE_ALIGNMENT,  # SizeOfHeaders
        0,  # CheckSum
        IMAGE_SUBSYSTEM_WINDOWS_CUI,
        0,  # DllCharacteristics
        0x100000,  # SizeOfStackReserve
        0x1000,  # SizeOfStackCommit
        0x100000,  # SizeOfHeapReserve
        0x1000,  # SizeOfHeapCommit
        0,  # LoaderFlags
        _PE_NUMBER_OF_DIRECTORIES,
    )

    data_directories = b"\x00" * (_PE_NUMBER_OF_DIRECTORIES * 8)
    optional_header = standard_fields + windows_fields + data_directories
    if len(optional_header) != optional_header_size:
        raise RuntimeError(
            f"optional header is {len(optional_header)} bytes, "
            f"header field declares {optional_header_size}"
        )

    section_header = struct.pack(
        "<8sIIIIIIHHI",
        b".text",
        text_size,  # VirtualSize
        _PE_TEXT_RVA,  # VirtualAddress
        raw_text_size,  # SizeOfRawData
        _PE_TEXT_RAW_OFFSET,  # PointerToRawData
        0,  # PointerToRelocations
        0,  # PointerToLinenumbers
        0,  # NumberOfRelocations
        0,  # NumberOfLinenumbers
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    )

    image = bytearray()
    image += dos_header
    image += _PE_DOS_STUB
    image += b"\x00" * (_PE_LFANEW - len(image))
    image += b"PE\x00\x00"
    image += coff_header
    image += optional_header
    image += section_header
    image += b"\x00" * (_PE_TEXT_RAW_OFFSET - len(image))
    image += target.code
    image += b"\x00" * (raw_text_size - text_size)
    return bytes(image)


# --------------------------------------------------------------------------- #
# PE emission via host toolchain
# --------------------------------------------------------------------------- #

FIXTURE_SOURCE = """\
volatile int revforge_fixture_sink;

int revforge_fixture_leaf(int value)
{
    return value + 42;
}

int revforge_fixture_branch(int value)
{
    if (value > 0) {
        return revforge_fixture_leaf(value);
    }
    return -value;
}

int main(void)
{
    revforge_fixture_sink = revforge_fixture_branch(7);
    return 0;
}
"""


def build_pe_with_toolchain(destination: Path, machine_flag: str) -> bool:
    """Compile the fixture source into a PE image. Returns False if no toolchain."""
    source = FIXTURE_ROOT / "fixture_source.c"
    source.write_text(FIXTURE_SOURCE, encoding="utf-8")

    destination.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "gcc",
        machine_flag,
        "-O1",
        "-fno-asynchronous-unwind-tables",
        "-o",
        str(destination),
        str(source),
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return False

    if completed.returncode != 0:
        raise RuntimeError(
            f"gcc failed for {destination.name} ({machine_flag}):\n{completed.stderr}"
        )
    return True


# --------------------------------------------------------------------------- #
# Fixture catalogue
# --------------------------------------------------------------------------- #

UNSUPPORTED_FORMAT_CONTENT = (
    b"RevForge fixture: this file intentionally carries no executable format.\n"
    b"It exists so that identification reports an unsupported format rather than\n"
    b"guessing an architecture.\n"
)


def _write(path: Path, payload: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return path


def build_all() -> list[Path]:
    """Emit every fixture and return the paths that were written."""
    written: list[Path] = []

    written.append(
        _write(
            FIXTURE_ROOT / "elf_x86_64" / "sample",
            build_elf(
                ElfTarget(machine=ELF_MACHINE_X86_64, code=CODE_X86_64, image_base=0x400000)
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "elf_arm64" / "sample",
            build_elf(
                ElfTarget(machine=ELF_MACHINE_AARCH64, code=CODE_ARM64, image_base=0x400000)
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "elf_x86" / "sample",
            build_elf(
                ElfTarget(
                    machine=ELF_MACHINE_386,
                    code=CODE_X86_32,
                    image_base=0x8048000,
                    bits=32,
                )
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "elf_arm" / "sample",
            build_elf(
                ElfTarget(
                    machine=ELF_MACHINE_ARM,
                    code=CODE_ARM32,
                    image_base=0x8000,
                    bits=32,
                )
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "pe_x86" / "sample.exe",
            build_pe(
                PeTarget(
                    machine=PE_MACHINE_I386,
                    code=CODE_X86_32,
                    image_base=0x400000,
                    bits=32,
                )
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "pe_arm64" / "sample.exe",
            build_pe(
                PeTarget(
                    machine=PE_MACHINE_ARM64,
                    code=CODE_ARM64,
                    image_base=0x140000000,
                    bits=64,
                )
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "macho_arm64" / "sample",
            build_macho64(
                MachOTarget(
                    cpu_type=CPU_TYPE_ARM64,
                    cpu_subtype=0,
                    code=CODE_ARM64,
                    image_base=0x100000000,
                )
            ),
        )
    )
    written.append(
        _write(
            FIXTURE_ROOT / "macho_x86_64" / "sample",
            build_macho64(
                MachOTarget(
                    cpu_type=CPU_TYPE_X86_64,
                    cpu_subtype=3,
                    code=CODE_X86_64,
                    image_base=0x100000000,
                )
            ),
        )
    )

    # A truncated ELF: the header promises program and section tables that the
    # file is far too short to contain.
    full_elf = build_elf(
        ElfTarget(machine=ELF_MACHINE_X86_64, code=CODE_X86_64, image_base=0x400000)
    )
    written.append(_write(FIXTURE_ROOT / "malformed" / "truncated.elf", full_elf[:48]))

    # A well-formed ELF whose machine field names an architecture that no backend
    # implements. RISC-V is a genuine little-endian ELF64 target, so the file is
    # internally consistent and the only reason to reject it is the architecture.
    written.append(
        _write(
            FIXTURE_ROOT / "unsupported" / "riscv.elf",
            build_elf(
                ElfTarget(machine=ELF_MACHINE_RISCV, code=CODE_RISCV64, image_base=0x400000)
            ),
        )
    )

    written.append(
        _write(FIXTURE_ROOT / "unsupported" / "plain.txt", UNSUPPORTED_FORMAT_CONTENT)
    )

    # The PE x86-64 fixture is a genuine compiler artifact when a host toolchain
    # exists, so that imports, relocations and unwind data are present for the
    # later analysis stages. The checked-in copy is used when gcc is absent.
    pe64 = FIXTURE_ROOT / "pe_x86_64" / "sample.exe"
    if build_pe_with_toolchain(pe64, "-m64"):
        written.append(pe64)

    return written


def main() -> None:
    for path in build_all():
        print(f"{path.relative_to(FIXTURE_ROOT.parent.parent)}: {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
