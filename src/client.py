"""
client.py
---------
Secure File Transfer System — Client

Connects to the server, completes the cryptographic handshake, encrypts
a file with AES-256-GCM, and streams it over TCP with SHA-256 integrity
verification.

Usage
-----
    python client.py <filepath> [--host HOST] [--port PORT]

Author : Ambar Shukla
Date   : August 2024
"""

import os
import sys
import math
import socket
import base64
import secrets
import argparse
import logging
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import crypto_utils as cu
import protocol as proto

logging.basicConfig(
    level=logging.INFO,
    format="[CLIENT %(levelname)s] %(message)s",
)
log = logging.getLogger("client")


class SecureFileClient:
    """Connects to SecureFileServer and transfers a file end-to-end encrypted."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9999):
        self.host = host
        self.port = port

        log.info("Generating RSA-2048 key pair …")
        self.private_key, self.public_key = cu.generate_rsa_keypair()
        self.public_pem = cu.serialize_public_key(self.public_key)
        log.info("RSA key pair ready.")

    # ─────────────────────────────────────────────────────────
    #  Public interface
    # ─────────────────────────────────────────────────────────

    def send_file(self, filepath: str) -> None:
        filepath = Path(filepath)
        if not filepath.is_file():
            raise FileNotFoundError(f"File not found: {filepath}")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect((self.host, self.port))
            log.info(f"Connected to {self.host}:{self.port}")

            server_public_key, aes_key, nonce_c, nonce_s = self._handshake(sock)
            self._send_file(sock, filepath, aes_key)

    # ─────────────────────────────────────────────────────────
    #  Handshake
    # ─────────────────────────────────────────────────────────

    def _handshake(self, sock: socket.socket):
        # Step 1 — HELLO
        nonce_c = secrets.token_hex(16)
        proto.send_raw(sock, proto.make_hello(nonce_c))
        log.info(f"  [1/4] HELLO sent  (nonce: {nonce_c[:16]}…)")

        # Step 2 — HELLO_ACK
        hdr, _ = proto.recv_raw(sock)
        assert hdr["type"] == "HELLO_ACK", f"Expected HELLO_ACK, got {hdr['type']}"
        nonce_s = hdr["nonce"]
        server_pem = base64.b64decode(hdr["server_public_key"])
        server_public_key = cu.deserialize_public_key(server_pem)
        log.info(f"  [2/4] HELLO_ACK received  (server nonce: {nonce_s[:16]}…)")

        # Step 3 — KEY_EXCHANGE
        aes_key = cu.generate_aes_key()
        enc_aes_key = cu.rsa_encrypt_key(server_public_key, aes_key)
        signed_data = (nonce_c + nonce_s).encode()
        signature = cu.rsa_sign(self.private_key, signed_data)

        proto.send_raw(
            sock,
            proto.make_key_exchange(enc_aes_key, self.public_pem, signature, nonce_c, nonce_s),
        )
        log.info(f"  [3/4] KEY_EXCHANGE sent  (AES key: {aes_key.hex()[:16]}…)")

        # Step 4 — KEY_ACK
        hdr, _ = proto.recv_raw(sock)
        if hdr["type"] != "KEY_ACK":
            raise ConnectionError(f"Key exchange rejected: {hdr.get('reason', 'unknown')}")
        log.info("  [4/4] KEY_ACK received — secure channel established.")

        return server_public_key, aes_key, nonce_c, nonce_s

    # ─────────────────────────────────────────────────────────
    #  File transfer
    # ─────────────────────────────────────────────────────────

    def _send_file(self, sock: socket.socket, filepath: Path, aes_key: bytes) -> None:
        plaintext = filepath.read_bytes()
        file_sha  = cu.sha256_bytes(plaintext)
        log.info(f"  Sending '{filepath.name}'  ({len(plaintext)} bytes)")
        log.info(f"  SHA-256: {file_sha}")

        # Encrypt entire file
        nonce, ciphertext = cu.aes_encrypt(aes_key, plaintext)
        encrypted_blob = nonce + ciphertext  # prepend nonce for receiver

        # Sign metadata
        filename  = filepath.name
        sig_data  = (filename + str(len(plaintext)) + file_sha).encode()
        signature = cu.rsa_sign(self.private_key, sig_data)

        # Dummy encrypted meta (could carry additional metadata in real system)
        meta_nonce, enc_meta = cu.aes_encrypt(aes_key, b'{"meta": "file transfer"}')

        # FILE_INFO
        proto.send_raw(
            sock,
            proto.make_file_info(filename, len(plaintext), file_sha, enc_meta, meta_nonce, signature),
        )

        # Wait for READY
        hdr, _ = proto.recv_raw(sock)
        assert hdr["type"] == "READY"

        # Stream chunks
        total = len(encrypted_blob)
        num_chunks = max(1, math.ceil(total / proto.CHUNK_SIZE))
        log.info(f"  Streaming {num_chunks} chunk(s) …")

        for seq in range(num_chunks):
            start = seq * proto.CHUNK_SIZE
            end   = min(start + proto.CHUNK_SIZE, total)
            chunk = encrypted_blob[start:end]
            chunk_hash = cu.sha256_bytes(chunk)
            proto.send_raw(sock, proto.make_file_chunk(seq, chunk, chunk_hash), chunk)
            sys.stdout.write(f"\r  Progress: {seq + 1}/{num_chunks} chunks")
            sys.stdout.flush()

        print()  # newline after progress
        proto.send_raw(sock, proto.make_eof(num_chunks))
        log.info("  EOF sent. Awaiting server confirmation …")

        # Final result
        hdr, _ = proto.recv_raw(sock)
        if hdr["type"] == "TRANSFER_OK":
            log.info("  ✓ TRANSFER_OK — file received and verified by server.")
        else:
            raise RuntimeError(f"Transfer failed: {hdr.get('reason', 'unknown error')}")


# ─────────────────────────────────────────────────────────────
#  CLI entry point
# ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Secure File Transfer Client")
    parser.add_argument("filepath", help="Path to the file to send")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    args = parser.parse_args()

    client = SecureFileClient(args.host, args.port)
    client.send_file(args.filepath)


if __name__ == "__main__":
    main()
