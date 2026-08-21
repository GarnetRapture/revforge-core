"""Pure-Python standard AES-128 / AES-192 / AES-256 decryption engine (ECB, CBC, CTR)."""

from __future__ import annotations

import struct
from typing import List


# Standard Rijndael S-Box and Inverse S-Box
_SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

_INV_SBOX = [
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
]

_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtimes(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


class AES:
    """NIST FIPS-197 AES-128 / AES-192 / AES-256 implementation."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError(f"Invalid AES key length: {len(key)} bytes (must be 16, 24, or 32).")

        self.key = key
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        self.round_keys = self._key_expansion(key)

    def _key_expansion(self, key: bytes) -> List[List[int]]:
        w = [list(key[4 * i : 4 * (i + 1)]) for i in range(self.nk)]
        for i in range(self.nk, 4 * (self.nr + 1)):
            temp = list(w[i - 1])
            if i % self.nk == 0:
                temp = [_SBOX[temp[1]], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
                temp[0] ^= _RCON[i // self.nk]
            elif self.nk > 6 and (i % self.nk == 4):
                temp = [_SBOX[temp[0]], _SBOX[temp[1]], _SBOX[temp[2]], _SBOX[temp[3]]]
            w.append([w[i - self.nk][j] ^ temp[j] for j in range(4)])

        # Group into 16-byte round key matrices
        round_keys = []
        for r in range(self.nr + 1):
            rk = []
            for c in range(4):
                rk.extend(w[r * 4 + c])
            round_keys.append(rk)
        return round_keys

    def decrypt_block(self, block: bytes) -> bytes:
        """Decrypt a single 16-byte block."""
        if len(block) != 16:
            raise ValueError(f"Block size must be 16 bytes, got {len(block)}")

        # State as 4x4 matrix
        state = [list(block[i : i + 4]) for i in range(0, 16, 4)]
        # Transpose to column-major
        state = [[state[r][c] for r in range(4)] for c in range(4)]

        # Initial AddRoundKey
        self._add_round_key(state, self.round_keys[self.nr])

        for r in range(self.nr - 1, 0, -1):
            self._inv_shift_rows(state)
            self._inv_sub_bytes(state)
            self._add_round_key(state, self.round_keys[r])
            self._inv_mix_columns(state)

        self._inv_shift_rows(state)
        self._inv_sub_bytes(state)
        self._add_round_key(state, self.round_keys[0])

        out = bytearray(16)
        for c in range(4):
            for r in range(4):
                out[c * 4 + r] = state[r][c]
        return bytes(out)

    def _inv_sub_bytes(self, state: List[List[int]]) -> None:
        for r in range(4):
            for c in range(4):
                state[r][c] = _INV_SBOX[state[r][c]]

    def _inv_shift_rows(self, state: List[List[int]]) -> None:
        state[1] = [state[1][3], state[1][0], state[1][1], state[1][2]]
        state[2] = [state[2][2], state[2][3], state[2][0], state[2][1]]
        state[3] = [state[3][1], state[3][2], state[3][3], state[3][0]]

    def _inv_mix_columns(self, state: List[List[int]]) -> None:
        for c in range(4):
            s0 = state[0][c]
            s1 = state[1][c]
            s2 = state[2][c]
            s3 = state[3][c]

            state[0][c] = _gmul(s0, 0x0E) ^ _gmul(s1, 0x0B) ^ _gmul(s2, 0x0D) ^ _gmul(s3, 0x09)
            state[1][c] = _gmul(s0, 0x09) ^ _gmul(s1, 0x0E) ^ _gmul(s2, 0x0B) ^ _gmul(s3, 0x0D)
            state[2][c] = _gmul(s0, 0x0D) ^ _gmul(s1, 0x09) ^ _gmul(s2, 0x0E) ^ _gmul(s3, 0x0B)
            state[3][c] = _gmul(s0, 0x0B) ^ _gmul(s1, 0x0D) ^ _gmul(s2, 0x09) ^ _gmul(s3, 0x0E)

    def _add_round_key(self, state: List[List[int]], rk: List[int]) -> None:
        for c in range(4):
            for r in range(4):
                state[r][c] ^= rk[c * 4 + r]

    def decrypt_ecb(self, ciphertext: bytes) -> bytes:
        """Decrypt ciphertext in ECB mode (padded to 16 bytes)."""
        out = bytearray()
        for i in range(0, len(ciphertext), 16):
            chunk = ciphertext[i : i + 16]
            if len(chunk) < 16:
                break
            out.extend(self.decrypt_block(chunk))
        return bytes(out)

    def decrypt_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        """Decrypt ciphertext in CBC mode using specified 16-byte IV."""
        if len(iv) != 16:
            raise ValueError("CBC IV must be 16 bytes.")
        out = bytearray()
        prev_block = iv
        for i in range(0, len(ciphertext), 16):
            chunk = ciphertext[i : i + 16]
            if len(chunk) < 16:
                break
            dec = self.decrypt_block(chunk)
            xored = bytes(b ^ p for b, p in zip(dec, prev_block))
            out.extend(xored)
            prev_block = chunk
        return bytes(out)

    def decrypt_ctr(self, ciphertext: bytes, nonce: bytes) -> bytes:
        """Decrypt / encrypt ciphertext in CTR mode."""
        if len(nonce) != 16:
            raise ValueError("CTR nonce/counter must be 16 bytes.")
        out = bytearray()
        counter_int = struct.unpack(">QQ", nonce)[1]
        nonce_prefix = nonce[:8]

        for i in range(0, len(ciphertext), 16):
            chunk = ciphertext[i : i + 16]
            ctr_block = nonce_prefix + struct.pack(">Q", counter_int)
            # In CTR mode, keystream is AES_encrypt(counter_block)
            # For decrypt_block we can use standard forward round keys or inverted
            # Standard forward block encryption for keystream:
            keystream = self._encrypt_block(ctr_block)
            out.extend(bytes(b ^ k for b, k in zip(chunk, keystream)))
            counter_int += 1
        return bytes(out)

    def _encrypt_block(self, block: bytes) -> bytes:
        """Forward encryption of single 16-byte block for CTR keystream."""
        state = [list(block[i : i + 4]) for i in range(0, 16, 4)]
        state = [[state[r][c] for r in range(4)] for c in range(4)]

        self._add_round_key(state, self.round_keys[0])

        for r in range(1, self.nr):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self.round_keys[r])

        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, self.round_keys[self.nr])

        out = bytearray(16)
        for c in range(4):
            for r in range(4):
                out[c * 4 + r] = state[r][c]
        return bytes(out)

    def _sub_bytes(self, state: List[List[int]]) -> None:
        for r in range(4):
            for c in range(4):
                state[r][c] = _SBOX[state[r][c]]

    def _shift_rows(self, state: List[List[int]]) -> None:
        state[1] = [state[1][1], state[1][2], state[1][3], state[1][0]]
        state[2] = [state[2][2], state[2][3], state[2][0], state[2][1]]
        state[3] = [state[3][3], state[3][0], state[3][1], state[3][2]]

    def _mix_columns(self, state: List[List[int]]) -> None:
        for c in range(4):
            s0 = state[0][c]
            s1 = state[1][c]
            s2 = state[2][c]
            s3 = state[3][c]
            state[0][c] = _xtimes(s0) ^ _xtimes(s1) ^ s1 ^ s2 ^ s3
            state[1][c] = s0 ^ _xtimes(s1) ^ _xtimes(s2) ^ s2 ^ s3
            state[2][c] = s0 ^ s1 ^ _xtimes(s2) ^ _xtimes(s3) ^ s3
            state[3][c] = _xtimes(s0) ^ s0 ^ s1 ^ s2 ^ _xtimes(s3)
