"""
test_crypto.py
--------------
Unit tests for the Secure File Transfer System.

Run with:  python -m pytest tests/ -v

Author : Ambar Shukla
Date   : August 2024
"""

import os
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

import pytest
import crypto_utils as cu
import protocol as proto

from cryptography.exceptions import InvalidTag


# ════════════════════════════════════════════════════════════
#  AES-256-GCM
# ════════════════════════════════════════════════════════════

class TestAES:
    def test_key_is_32_bytes(self):
        key = cu.generate_aes_key()
        assert len(key) == 32

    def test_roundtrip(self):
        key = cu.generate_aes_key()
        plaintext = b"Hello, secure world!"
        nonce, ciphertext = cu.aes_encrypt(key, plaintext)
        decrypted = cu.aes_decrypt(key, nonce, ciphertext)
        assert decrypted == plaintext

    def test_ciphertext_differs_from_plaintext(self):
        key = cu.generate_aes_key()
        plaintext = b"Secret data"
        nonce, ciphertext = cu.aes_encrypt(key, plaintext)
        assert ciphertext != plaintext

    def test_wrong_key_raises(self):
        key1 = cu.generate_aes_key()
        key2 = cu.generate_aes_key()
        nonce, ciphertext = cu.aes_encrypt(key1, b"data")
        with pytest.raises(InvalidTag):
            cu.aes_decrypt(key2, nonce, ciphertext)

    def test_tampered_ciphertext_raises(self):
        key = cu.generate_aes_key()
        nonce, ciphertext = cu.aes_encrypt(key, b"important message")
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF
        with pytest.raises(InvalidTag):
            cu.aes_decrypt(key, nonce, bytes(tampered))

    def test_unique_nonces(self):
        key = cu.generate_aes_key()
        nonces = [cu.aes_encrypt(key, b"x")[0] for _ in range(50)]
        assert len(set(nonces)) == 50  # all unique


# ════════════════════════════════════════════════════════════
#  RSA
# ════════════════════════════════════════════════════════════

class TestRSA:
    def setup_method(self):
        self.priv, self.pub = cu.generate_rsa_keypair()

    def test_key_exchange_roundtrip(self):
        aes_key = cu.generate_aes_key()
        enc = cu.rsa_encrypt_key(self.pub, aes_key)
        dec = cu.rsa_decrypt_key(self.priv, enc)
        assert dec == aes_key

    def test_wrong_private_key_fails(self):
        priv2, _ = cu.generate_rsa_keypair()
        aes_key = cu.generate_aes_key()
        enc = cu.rsa_encrypt_key(self.pub, aes_key)
        with pytest.raises(Exception):
            cu.rsa_decrypt_key(priv2, enc)

    def test_signature_valid(self):
        data = b"nonce_c_abc" + b"nonce_s_xyz"
        sig = cu.rsa_sign(self.priv, data)
        assert cu.rsa_verify(self.pub, data, sig) is True

    def test_signature_wrong_data(self):
        data = b"original data"
        sig = cu.rsa_sign(self.priv, data)
        assert cu.rsa_verify(self.pub, b"tampered data", sig) is False

    def test_signature_wrong_key(self):
        _, pub2 = cu.generate_rsa_keypair()
        data = b"some data"
        sig = cu.rsa_sign(self.priv, data)
        assert cu.rsa_verify(pub2, data, sig) is False

    def test_pem_serialization_roundtrip(self):
        pem = cu.serialize_public_key(self.pub)
        loaded = cu.deserialize_public_key(pem)
        # Verify a signature made with original key is valid via loaded key
        data = b"test"
        sig = cu.rsa_sign(self.priv, data)
        assert cu.rsa_verify(loaded, data, sig) is True


# ════════════════════════════════════════════════════════════
#  SHA-256
# ════════════════════════════════════════════════════════════

class TestSHA256:
    def test_hash_is_hex_string(self):
        h = cu.sha256_bytes(b"test")
        assert len(h) == 64
        int(h, 16)  # must be valid hex

    def test_known_hash(self):
        # SHA-256("abc") is well-known
        import hashlib
        assert cu.sha256_bytes(b"abc") == hashlib.sha256(b"abc").hexdigest()

    def test_integrity_verify_pass(self):
        data = b"important file contents"
        h = cu.sha256_bytes(data)
        assert cu.verify_integrity(data, h) is True

    def test_integrity_verify_fail(self):
        data = b"important file contents"
        h = cu.sha256_bytes(data)
        assert cu.verify_integrity(b"modified contents", h) is False

    def test_file_hash(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"file data for hashing")
            fname = f.name
        try:
            h = cu.sha256_file(fname)
            assert h == cu.sha256_bytes(b"file data for hashing")
        finally:
            os.unlink(fname)


# ════════════════════════════════════════════════════════════
#  End-to-End Integration Test
# ════════════════════════════════════════════════════════════

class TestEndToEnd:
    def test_full_transfer(self):
        """Start server thread, send a file, verify it arrives intact."""
        import socket, tempfile
        from src.server import SecureFileServer
        from src.client import SecureFileClient

        PORT = 19998
        CONTENT = b"End-to-end integration test payload: " + os.urandom(512)

        with tempfile.TemporaryDirectory() as tmpdir:
            send_dir = Path(tmpdir) / "s"; send_dir.mkdir()
            recv_dir = Path(tmpdir) / "r"; recv_dir.mkdir()
            sample   = send_dir / "e2e_test.bin"
            sample.write_bytes(CONTENT)

            server = SecureFileServer("127.0.0.1", PORT, str(recv_dir))
            t = threading.Thread(target=server.serve_once, daemon=True)
            t.start()
            time.sleep(0.3)

            client = SecureFileClient("127.0.0.1", PORT)
            client.send_file(str(sample))
            t.join(timeout=10)

            received = recv_dir / "e2e_test.bin"
            assert received.exists()
            assert received.read_bytes() == CONTENT
