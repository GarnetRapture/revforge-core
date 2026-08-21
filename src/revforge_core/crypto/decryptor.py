"""Automated stream decryptor using Known Plaintext Attacks (KPA) and statistical scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass(frozen=True)
class DecryptionResult:
    algorithm: str
    key: bytes
    decrypted_data: bytes
    score: float
    matched_pattern: Optional[str] = None


class AutoDecryptor:
    """Automated brute-force and heuristic decryptor for XOR, RC4, and bit-rotation ciphers."""

    KNOWN_HEADER_SIGNATURES = [
        (b"MZ\x90\x00", "PE / DOS Executable Header"),
        (b"\x7fELF", "ELF Executable Header"),
        (b"\xca\xfe\xba\xbe", "Mach-O / Java Header"),
        (b"dex\n035\x00", "Android DEX Header"),
        (b"UnityFS", "Unity AssetBundle Header"),
        (b"SQLite format 3\x00", "SQLite Database Header"),
        (b"PK\x03\x04", "ZIP / APK Archive Header"),
        (b"{\n", "JSON Object"),
        (b"<?xml", "XML Document"),
        (b"http://", "HTTP URL"),
        (b"https://", "HTTPS URL"),
    ]

    @classmethod
    def decrypt_single_byte_xor(cls, data: bytes) -> List[DecryptionResult]:
        """Brute-force all 256 single-byte XOR keys and score the outputs."""
        results: List[DecryptionResult] = []
        for k in range(1, 256):
            dec = bytes(b ^ k for b in data)
            score, pattern = cls._score_payload(dec)
            if score > 0.4:
                results.append(
                    DecryptionResult(
                        algorithm="xor_1byte",
                        key=bytes([k]),
                        decrypted_data=dec,
                        score=score,
                        matched_pattern=pattern,
                    )
                )
        results.sort(key=lambda r: r.score, reverse=True)
        return results

    @classmethod
    def decrypt_multibyte_xor_kpa(
        cls,
        data: bytes,
        known_prefix: bytes,
        max_key_len: int = 16,
    ) -> Optional[DecryptionResult]:
        """Perform Known Plaintext Attack (KPA) on the first bytes to recover repeating XOR key."""
        if len(data) < len(known_prefix):
            return None

        key_len = len(known_prefix)
        if key_len > max_key_len:
            key_len = max_key_len
            known_prefix = known_prefix[:key_len]

        # Derive candidate key
        cand_key = bytes(data[i] ^ known_prefix[i] for i in range(len(known_prefix)))
        dec = cls.xor_repeating(data, cand_key)
        score, pattern = cls._score_payload(dec)

        return DecryptionResult(
            algorithm=f"xor_multibyte_kpa_{len(cand_key)}",
            key=cand_key,
            decrypted_data=dec,
            score=score,
            matched_pattern=pattern,
        )

    @classmethod
    def decrypt_rolling_xor(cls, data: bytes, init_key: int, delta: int = 1) -> bytes:
        """Decrypt data encrypted with Rolling / Incremental XOR key."""
        out = bytearray(len(data))
        curr_key = init_key & 0xFF
        for idx, b in enumerate(data):
            out[idx] = b ^ curr_key
            curr_key = (curr_key + delta) & 0xFF
        return bytes(out)

    @classmethod
    def decrypt_index_xor(cls, data: bytes, key: int) -> bytes:
        """Decrypt data encrypted with Index-dependent XOR: out[i] = in[i] ^ key ^ (i & 0xFF)."""
        out = bytearray(len(data))
        k = key & 0xFF
        for idx, b in enumerate(data):
            out[idx] = b ^ k ^ (idx & 0xFF)
        return bytes(out)

    @classmethod
    def decrypt_chained_xor(cls, data: bytes, key: int, iv: int = 0) -> bytes:
        """Decrypt data encrypted with Chained CBC-style XOR: out[i] = in[i] ^ key ^ in[i-1]."""
        out = bytearray(len(data))
        prev = iv & 0xFF
        k = key & 0xFF
        for idx, b in enumerate(data):
            out[idx] = b ^ k ^ prev
            prev = b
        return bytes(out)

    @classmethod
    def decrypt_rc4(cls, data: bytes, key: bytes) -> bytes:

        """Decrypt data using RC4 (Rivest Cipher 4) stream cipher."""
        # Key-scheduling algorithm (KSA)
        s = list(range(256))
        j = 0
        key_len = len(key)
        for i in range(256):
            j = (j + s[i] + key[i % key_len]) % 256
            s[i], s[j] = s[j], s[i]

        # Pseudo-random generation algorithm (PRGA)
        out = bytearray(len(data))
        i = 0
        j = 0
        for idx, byte_val in enumerate(data):
            i = (i + 1) % 256
            j = (j + s[i]) % 256
            s[i], s[j] = s[j], s[i]
            k = s[(s[i] + s[j]) % 256]
            out[idx] = byte_val ^ k

        return bytes(out)

    @classmethod
    def decrypt_ror(cls, data: bytes, shift: int = 3) -> bytes:
        """Decrypt bitwise ROR (Rotate Right) encoded stream via ROL (Rotate Left)."""
        shift = shift % 8
        out = bytearray(len(data))
        for idx, b in enumerate(data):
            # Left rotate
            out[idx] = ((b << shift) | (b >> (8 - shift))) & 0xFF
        return bytes(out)

    @classmethod
    def decrypt_rol(cls, data: bytes, shift: int = 3) -> bytes:
        """Decrypt bitwise ROL (Rotate Left) encoded stream via ROR (Rotate Right)."""
        shift = shift % 8
        out = bytearray(len(data))
        for idx, b in enumerate(data):
            # Right rotate
            out[idx] = ((b >> shift) | (b << (8 - shift))) & 0xFF
        return bytes(out)

    @classmethod
    def xor_repeating(cls, data: bytes, key: bytes) -> bytes:
        """XOR buffer with a repeating multibyte key."""
        if not key:
            return data
        key_len = len(key)
        return bytes(b ^ key[i % key_len] for i, b in enumerate(data))

    @classmethod
    def auto_decrypt(cls, data: bytes) -> List[DecryptionResult]:
        """Automatically test single-byte XOR, common ROR/ROL rotations, and KPA header signatures."""
        candidates: List[DecryptionResult] = []

        # 1. Single byte XOR
        candidates.extend(cls.decrypt_single_byte_xor(data))

        # 2. Rolling / Incremental XOR
        for init_k in range(256):
            for delta in (1, 2, 3, 5, 7, 0x11, 0x55):
                r_dec = cls.decrypt_rolling_xor(data, init_k, delta)
                score, pat = cls._score_payload(r_dec)
                if score > 0.45:
                    candidates.append(
                        DecryptionResult(
                            algorithm=f"rolling_xor_k{init_k}_d{delta}",
                            key=bytes([init_k, delta]),
                            decrypted_data=r_dec,
                            score=score,
                            matched_pattern=pat,
                        )
                    )

        # 3. Index-dependent XOR
        for k in range(256):
            idx_dec = cls.decrypt_index_xor(data, k)
            score, pat = cls._score_payload(idx_dec)
            if score > 0.45:
                candidates.append(
                    DecryptionResult(
                        algorithm=f"index_xor_k{k}",
                        key=bytes([k]),
                        decrypted_data=idx_dec,
                        score=score,
                        matched_pattern=pat,
                    )
                )

        # 4. Chained CBC-style XOR
        for k in range(256):
            c_dec = cls.decrypt_chained_xor(data, k)
            score, pat = cls._score_payload(c_dec)
            if score > 0.45:
                candidates.append(
                    DecryptionResult(
                        algorithm=f"chained_xor_k{k}",
                        key=bytes([k]),
                        decrypted_data=c_dec,
                        score=score,
                        matched_pattern=pat,
                    )
                )

        # 5. ROR / ROL rotations
        for shift in range(1, 8):
            ror_dec = cls.decrypt_ror(data, shift)
            score, pat = cls._score_payload(ror_dec)
            if score > 0.4:
                candidates.append(
                    DecryptionResult(
                        algorithm=f"ror_{shift}",
                        key=bytes([shift]),
                        decrypted_data=ror_dec,
                        score=score,
                        matched_pattern=pat,
                    )
                )

        # 6. Known header KPA

        for sig, name in cls.KNOWN_HEADER_SIGNATURES:
            res = cls.decrypt_multibyte_xor_kpa(data, sig)
            if res and res.score > 0.5:
                candidates.append(res)

        candidates.sort(key=lambda r: r.score, reverse=True)
        return candidates

    @classmethod
    def _score_payload(cls, data: bytes) -> Tuple[float, Optional[str]]:
        """Score decrypted payload readability and magic signature presence."""
        if not data:
            return 0.0, None

        # Check known signatures
        for sig, name in cls.KNOWN_HEADER_SIGNATURES:
            if data.startswith(sig):
                return 1.0, f"Header: {name}"

        # Printable ASCII and whitespace ratio
        printable_count = sum(1 for b in data if (32 <= b <= 126 or b in (9, 10, 13)))
        ratio = printable_count / len(data)

        # English letter frequency boost
        alpha_count = sum(1 for b in data if (65 <= b <= 90 or 97 <= b <= 122))
        alpha_ratio = alpha_count / len(data)

        score = (ratio * 0.7) + (alpha_ratio * 0.3)
        return score, ("Text stream" if score > 0.75 else None)
