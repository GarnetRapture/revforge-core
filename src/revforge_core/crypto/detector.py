"""Cryptographic constant signature detection and entropy-based packing analysis."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math
import struct
from typing import List


class CryptoKind(str, Enum):
    AES_SBOX = "aes_sbox"
    AES_INV_SBOX = "aes_inv_sbox"
    AES_TTABLE = "aes_ttable"
    AES_RCON = "aes_rcon"
    AES_NI_INSN = "aes_ni_instruction"
    CHACHA20_SIG = "chacha20_constants"
    SHA256_CONSTANTS = "sha256_constants"
    MD5_CONSTANTS = "md5_constants"
    TEA_DELTA = "tea_delta"
    CRC32_TABLE = "crc32_table"
    RC4_KSA = "rc4_ksa_pattern"
    HIGH_ENTROPY_PACKED = "high_entropy_packed"


@dataclass(frozen=True)
class CryptoFinding:
    kind: CryptoKind
    name: str
    offset: int
    size: int
    confidence: float
    description: str


# Standard Crypto Constants (Exact Byte Sequences)
_AES_SBOX_PREFIX = bytes([
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
])

_AES_INV_SBOX_PREFIX = bytes([
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
    0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
])

# AES T0 Table (1024 bytes) prefix
_AES_T0_PREFIX = struct.pack(
    "<IIII",
    0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D
)

# AES RCON Table prefix
_AES_RCON_PREFIX = bytes([
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
])

# ChaCha20 / Salsa20 constant "expand 32-byte k"
_CHACHA20_TAU = b"expand 32-byte k"
_CHACHA20_SIGMA = b"expand 16-byte k"

_SHA256_K_PREFIX = struct.pack(
    "<IIII",
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5
)

_MD5_T_PREFIX = struct.pack(
    "<IIII",
    0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE
)

_CRC32_POLY_LE = struct.pack("<I", 0xEDB88320)
_CRC32_POLY_BE = struct.pack(">I", 0xEDB88320)

_TEA_DELTA_LE = struct.pack("<I", 0x9E3779B9)
_TEA_DELTA_BE = struct.pack(">I", 0x9E3779B9)
_TEA_INV_DELTA_LE = struct.pack("<I", 0x61C88647)

# AES-NI Opcodes (x86_64 hardware acceleration)
_AESNI_OPCODES = [
    (b"\x66\x0f\x38\xdc", "AESENC (AES Encrypt Round)"),
    (b"\x66\x0f\x38\xdd", "AESENCLAST (AES Encrypt Last Round)"),
    (b"\x66\x0f\x38\xde", "AESDEC (AES Decrypt Round)"),
    (b"\x66\x0f\x38\xdf", "AESDECLAST (AES Decrypt Last Round)"),
    (b"\x66\x0f\x38\xdb", "AESIMC (AES Inverse Mix Columns)"),
    (b"\x66\x0f\x3a\xdf", "AESKEYGENASSIST (AES Key Generation Assist)"),
]



class CryptoDetector:
    """Detects cryptographic primitives, constants, and packed data streams."""

    def __init__(self, data: bytes):
        self.data = data

    def scan_all(self) -> List[CryptoFinding]:
        """Run all signature scans and entropy evaluations across the buffer."""
        findings: List[CryptoFinding] = []
        findings.extend(self.scan_constants())
        findings.extend(self.scan_entropy_blocks())
        return findings

    def scan_constants(self) -> List[CryptoFinding]:
        """Scan for known cryptographic tables and magic constants."""
        findings: List[CryptoFinding] = []
        data = self.data

        # 1. AES S-Box
        idx = 0
        while True:
            pos = data.find(_AES_SBOX_PREFIX, idx)
            if pos == -1:
                break
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.AES_SBOX,
                    name="AES S-Box",
                    offset=pos,
                    size=256,
                    confidence=0.99,
                    description="Standard Rijndael / AES Substitution Box (S-Box)",
                )
            )
            idx = pos + 1

        # 2. AES Inverse S-Box
        idx = 0
        while True:
            pos = data.find(_AES_INV_SBOX_PREFIX, idx)
            if pos == -1:
                break
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.AES_INV_SBOX,
                    name="AES Inverse S-Box",
                    offset=pos,
                    size=256,
                    confidence=0.99,
                    description="Standard AES Inverse Substitution Box for Decryption",
                )
            )
            idx = pos + 1

        # 3. AES T0 Table (Lookup optimization)
        idx = 0
        while True:
            pos = data.find(_AES_T0_PREFIX, idx)
            if pos == -1:
                break
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.AES_TTABLE,
                    name="AES T-Table (T0)",
                    offset=pos,
                    size=1024,
                    confidence=0.99,
                    description="Fast AES 32-bit transformation lookup table (T0)",
                )
            )
            idx = pos + 1

        # 4. AES RCON Table
        idx = 0
        while True:
            pos = data.find(_AES_RCON_PREFIX, idx)
            if pos == -1:
                break
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.AES_RCON,
                    name="AES RCON Table",
                    offset=pos,
                    size=10,
                    confidence=0.95,
                    description="AES Round Constants (RCON) for Key Schedule",
                )
            )
            idx = pos + 1

        # 5. ChaCha20 / Salsa20 Constants
        for sig, desc in [(_CHACHA20_TAU, "ChaCha20 'expand 32-byte k'"), (_CHACHA20_SIGMA, "ChaCha20 'expand 16-byte k'")]:
            idx = 0
            while True:
                pos = data.find(sig, idx)
                if pos == -1:
                    break
                findings.append(
                    CryptoFinding(
                        kind=CryptoKind.CHACHA20_SIG,
                        name="ChaCha20 Constants",
                        offset=pos,
                        size=len(sig),
                        confidence=0.99,
                        description=desc,
                    )
                )
                idx = pos + 1

        # 6. Hardware AES-NI Instruction Opcodes
        for opcode_bytes, desc in _AESNI_OPCODES:
            idx = 0
            while True:
                pos = data.find(opcode_bytes, idx)
                if pos == -1:
                    break
                findings.append(
                    CryptoFinding(
                        kind=CryptoKind.AES_NI_INSN,
                        name="AES-NI Instruction",
                        offset=pos,
                        size=len(opcode_bytes),
                        confidence=0.90,
                        description=f"x86 Hardware Accelerated {desc}",
                    )
                )
                idx = pos + 1


        # 3. SHA-256 Round Constants
        idx = 0
        while True:
            pos = data.find(_SHA256_K_PREFIX, idx)
            if pos == -1:
                break
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.SHA256_CONSTANTS,
                    name="SHA-256 K Table",
                    offset=pos,
                    size=256,
                    confidence=0.99,
                    description="SHA-256 64-word round constant table K[0..63]",
                )
            )
            idx = pos + 1

        # 4. MD5 Sine Constants
        idx = 0
        while True:
            pos = data.find(_MD5_T_PREFIX, idx)
            if pos == -1:
                break
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.MD5_CONSTANTS,
                    name="MD5 Table T",
                    offset=pos,
                    size=256,
                    confidence=0.99,
                    description="MD5 transformation constant table T[1..64]",
                )
            )
            idx = pos + 1

        # 5. TEA / XTEA Delta
        for pat, desc in [
            (_TEA_DELTA_LE, "TEA/XTEA Delta (0x9E3779B9 LE)"),
            (_TEA_DELTA_BE, "TEA/XTEA Delta (0x9E3779B9 BE)"),
            (_TEA_INV_DELTA_LE, "TEA/XTEA Inverse Delta (0x61C88647 LE)"),
        ]:
            idx = 0
            while True:
                pos = data.find(pat, idx)
                if pos == -1:
                    break
                findings.append(
                    CryptoFinding(
                        kind=CryptoKind.TEA_DELTA,
                        name="TEA Delta",
                        offset=pos,
                        size=4,
                        confidence=0.95,
                        description=desc,
                    )
                )
                idx = pos + 1

        # 6. CRC32 Polynomial
        for pat in (_CRC32_POLY_LE, _CRC32_POLY_BE):
            idx = 0
            while True:
                pos = data.find(pat, idx)
                if pos == -1:
                    break
                findings.append(
                    CryptoFinding(
                        kind=CryptoKind.CRC32_TABLE,
                        name="CRC32 Polynomial",
                        offset=pos,
                        size=4,
                        confidence=0.90,
                        description="IEEE 802.3 CRC32 polynomial (0xEDB88320)",
                    )
                )
                idx = pos + 1

        return findings

    def scan_entropy_blocks(self, block_size: int = 512, threshold: float = 7.2) -> List[CryptoFinding]:
        """Scan buffer in chunks to detect high-entropy encrypted/packed regions."""
        findings: List[CryptoFinding] = []
        data_len = len(self.data)
        if data_len < block_size:
            if data_len > 64:
                ent = self.calculate_entropy(self.data)
                if ent >= threshold:
                    findings.append(
                        CryptoFinding(
                            kind=CryptoKind.HIGH_ENTROPY_PACKED,
                            name="High Entropy Stream",
                            offset=0,
                            size=data_len,
                            confidence=min(1.0, ent / 8.0),
                            description=f"High entropy block (Shannon: {ent:.2f}/8.00)",
                        )
                    )
            return findings

        # Contiguous high entropy aggregation
        in_high = False
        start_off = 0

        for off in range(0, data_len, block_size):
            chunk = self.data[off : min(off + block_size, data_len)]
            if len(chunk) < 32:
                break
            ent = self.calculate_entropy(chunk)
            if ent >= threshold:
                if not in_high:
                    in_high = True
                    start_off = off
            else:
                if in_high:
                    in_high = False
                    length = off - start_off
                    findings.append(
                        CryptoFinding(
                            kind=CryptoKind.HIGH_ENTROPY_PACKED,
                            name="Encrypted / Packed Span",
                            offset=start_off,
                            size=length,
                            confidence=0.88,
                            description=f"Encrypted/Compressed payload span from 0x{start_off:X} to 0x{off:X}",
                        )
                    )

        if in_high:
            length = data_len - start_off
            findings.append(
                CryptoFinding(
                    kind=CryptoKind.HIGH_ENTROPY_PACKED,
                    name="Encrypted / Packed Span",
                    offset=start_off,
                    size=length,
                    confidence=0.88,
                    description=f"Encrypted/Compressed payload span from 0x{start_off:X} to 0x{data_len:X}",
                )
            )

        return findings

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """Compute Shannon entropy (0.0 to 8.0 bits per byte)."""
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = len(data)
        entropy = 0.0
        for c in counts:
            if c > 0:
                p = c / n
                entropy -= p * math.log2(p)
        return entropy
