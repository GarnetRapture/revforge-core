"""Tests for cryptographic constant detection, entropy analysis, and automated stream decryptors."""

import struct
from revforge_core.crypto.decryptor import AutoDecryptor
from revforge_core.crypto.detector import CryptoDetector, CryptoKind


def test_crypto_constant_detection():
    # Construct buffer with AES S-box prefix and TEA delta
    aes_sbox_prefix = bytes([
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    ])
    tea_delta = struct.pack("<I", 0x9E3779B9)

    buf = b"\x00" * 32 + aes_sbox_prefix + b"\x90" * 16 + tea_delta + b"\x00" * 32

    detector = CryptoDetector(buf)
    findings = detector.scan_constants()

    assert len(findings) >= 2
    kinds = [f.kind for f in findings]
    assert CryptoKind.AES_SBOX in kinds
    assert CryptoKind.TEA_DELTA in kinds


def test_automated_xor_decryption():
    plaintext = b"MZ\x90\x00" + b"This is decrypted payload code text with sensitive strings!"
    key = 0x5A
    encrypted = bytes(b ^ key for b in plaintext)

    results = AutoDecryptor.decrypt_single_byte_xor(encrypted)
    assert len(results) > 0
    top = results[0]
    assert top.key == bytes([key])
    assert top.decrypted_data == plaintext
    assert top.score >= 0.8


def test_rc4_decryption():
    key = b"revforge_secret_key_123"
    plaintext = b"Hello Secure Payload Data Stream"
    encrypted = AutoDecryptor.decrypt_rc4(plaintext, key)
    assert encrypted != plaintext

    decrypted = AutoDecryptor.decrypt_rc4(encrypted, key)
    assert decrypted == plaintext


def test_multibyte_kpa_xor():
    known_header = b"MZ\x90\x00"
    payload = known_header + b"Additional secret executable code..."
    key = b"\x12\x34\x56\x78"
    encrypted = AutoDecryptor.xor_repeating(payload, key)

    res = AutoDecryptor.decrypt_multibyte_xor_kpa(encrypted, known_header)
    assert res is not None
    assert res.decrypted_data.startswith(known_header)
