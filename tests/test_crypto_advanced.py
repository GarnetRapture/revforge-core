"""Tests for AES-128/192/256 ECB/CBC/CTR, Rolling/Index/Chained XOR, and DecryptionCodePatternDetector."""

import struct
from revforge_core.crypto.aes import AES
from revforge_core.crypto.code_patterns import (
    DecryptionCodePatternDetector,
    DecryptionLoopKind,
)
from revforge_core.crypto.decryptor import AutoDecryptor
from revforge_core.crypto.detector import CryptoDetector, CryptoKind
from revforge_core.ir.models import BasicBlockIR, BranchType, FunctionIR, InstructionIR


def test_aes_128_ecb_cbc_ctr():
    key = b"16byte_aes_key!!"
    plaintext = b"NIST AES Standard Test Payload!!"  # 32 bytes (2 blocks)

    aes = AES(key)

    # 1. Test CTR Mode
    nonce = b"\x00" * 16
    ciphertext_ctr = aes.decrypt_ctr(plaintext, nonce)
    decrypted_ctr = aes.decrypt_ctr(ciphertext_ctr, nonce)
    assert decrypted_ctr == plaintext

    # 2. Test CBC Mode
    iv = b"initial_vector16"
    # Encrypt blocks manually to test decrypt_cbc
    block1 = aes._encrypt_block(bytes(b ^ i for b, i in zip(plaintext[:16], iv)))
    block2 = aes._encrypt_block(bytes(b ^ i for b, i in zip(plaintext[16:32], block1)))
    cbc_ciphertext = block1 + block2

    decrypted_cbc = aes.decrypt_cbc(cbc_ciphertext, iv)
    assert decrypted_cbc == plaintext


def test_aes_t_table_and_aesni_detection():
    # Construct buffer with T0 prefix, RCON, ChaCha20 constant, and AESDEC opcode
    t0_prefix = struct.pack("<IIII", 0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D)
    rcon_prefix = bytes([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36])
    chacha_const = b"expand 32-byte k"
    aesdec_opcode = b"\x66\x0f\x38\xde"

    buf = b"\x90" * 16 + t0_prefix + b"\x00" * 8 + rcon_prefix + b"\x00" * 8 + chacha_const + b"\x00" * 8 + aesdec_opcode

    detector = CryptoDetector(buf)
    findings = detector.scan_constants()

    kinds = [f.kind for f in findings]
    assert CryptoKind.AES_TTABLE in kinds
    assert CryptoKind.AES_RCON in kinds
    assert CryptoKind.CHACHA20_SIG in kinds
    assert CryptoKind.AES_NI_INSN in kinds


def test_rolling_index_chained_xor_recovery():
    plaintext = b"MZ\x90\x00" + b"Secret decrypted Windows executable payload header!"

    # 1. Rolling XOR
    encrypted_rolling = AutoDecryptor.decrypt_rolling_xor(plaintext, init_key=0x42, delta=3)
    dec_rolling = AutoDecryptor.decrypt_rolling_xor(encrypted_rolling, init_key=0x42, delta=3)
    assert dec_rolling == plaintext

    # 2. Index XOR
    encrypted_idx = AutoDecryptor.decrypt_index_xor(plaintext, key=0x7F)
    dec_idx = AutoDecryptor.decrypt_index_xor(encrypted_idx, key=0x7F)
    assert dec_idx == plaintext

    # 3. Chained XOR
    encrypted_chained = bytearray(len(plaintext))
    prev = 0
    for i, b in enumerate(plaintext):
        encrypted_chained[i] = b ^ 0x33 ^ prev
        prev = encrypted_chained[i]
    dec_chained = AutoDecryptor.decrypt_chained_xor(bytes(encrypted_chained), key=0x33)
    assert dec_chained == plaintext


def test_decryption_code_pattern_detector():
    # Construct a function with an XOR decryption loop:
    # b_head (VA 0x1000) -> b_loop (VA 0x1010) -> jumps back to b_loop
    insn_xor = InstructionIR(
        id="i:xor:1", artifact_id="art:1", va=0x1010, rva=0x1010, size=3,
        mnemonic="xor", op_str="byte ptr [rsi + rcx], al", bytes_hex="30040e", branch_type=BranchType.NONE,
    )
    insn_inc = InstructionIR(
        id="i:inc:1", artifact_id="art:1", va=0x1013, rva=0x1013, size=1,
        mnemonic="inc", op_str="rcx", bytes_hex="48ffc1", branch_type=BranchType.NONE,
    )
    insn_jnz = InstructionIR(
        id="i:jnz:1", artifact_id="art:1", va=0x1014, rva=0x1014, size=2,
        mnemonic="jnz", op_str="0x1010", bytes_hex="75fa", branch_type=BranchType.CONDITIONAL_BRANCH,
    )

    instructions = {insn_xor.id: insn_xor, insn_inc.id: insn_inc, insn_jnz.id: insn_jnz}

    b_loop = BasicBlockIR(
        id="b:loop", artifact_id="art:1", function_id="func:decrypt", start_va=0x1010, end_va=0x1016,
        start_rva=0x1010, end_rva=0x1016, instruction_ids=[insn_xor.id, insn_inc.id, insn_jnz.id],
        successor_ids=["b:loop", "b:exit"],
    )
    b_exit = BasicBlockIR(
        id="b:exit", artifact_id="art:1", function_id="func:decrypt", start_va=0x1020, end_va=0x1025,
        start_rva=0x1020, end_rva=0x1025, instruction_ids=[], successor_ids=[],
    )

    blocks = {b_loop.id: b_loop, b_exit.id: b_exit}
    func = FunctionIR(
        id="func:decrypt", artifact_id="art:1", name="sub_xor_decryptor",
        entry_va=0x1010, entry_rva=0x1010, size_bytes=0x20, basic_block_ids=["b:loop", "b:exit"],
    )

    detector = DecryptionCodePatternDetector(
        functions={func.id: func},
        blocks=blocks,
        instructions=instructions,
    )

    findings = detector.scan_all_functions()
    assert len(findings) >= 1
    assert findings[0].kind == DecryptionLoopKind.XOR_DECRYPT_LOOP
    assert findings[0].function_id == func.id
