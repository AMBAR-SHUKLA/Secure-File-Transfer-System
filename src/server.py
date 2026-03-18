"""
server.py
---------
Secure File Transfer System — Server

Listens for incoming TCP connections, performs the cryptographic handshake,
receives AES-256-encrypted file data, verifies SHA-256 integrity, and saves
the file to the output directory.

Usage
-----
    python server.py [--host HOST] [--port PORT] [--output-dir DIR]

Defaults: 127.0.0.1 : 9999, output saved to ./received_files/

Author : Ambar Shukla
Date   : August 2024
"""

import os
import sys
import socket
import base64
import secrets
import argparse
import logging
from pathlib import Path

# Allow running from project root
sys.path.insert(0, str(Path(__file__).parent))

import crypto_utils as cu
import protocol as proto

logging.basicConfig(
    level=logging.INFO,
    format="[SERVER %(levelname)s] %(message)s",
)
log = logging.getLogger("server")


class SecureFileServer:
    """Single-connection secure file receiver."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9999, output_dir: str = "received_files"):
        self.host = host
        self.port = port
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Generate server RSA key pair on startup
        log.info("Generating RSA-2048 key pair …")
        self.private_key, self.public_key = cu.generate_rsa_keypair()
        self.public_pem = cu.serialize_public_key(self.public_key)
        log.info("RSA key pair ready.")

    # ─────────────────────────────────────────────────────────
    #  Public interface
    # ─────────────────────────────────────────────────────────

    def serve_forever(self) -> None:
        """Accept connections in a loop (one at a time)."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port))
            srv.listen(1)
            log.info(f"Listening on {self.host}:{self.port}  (Ctrl-C to stop)")
            while True:
                conn, addr = srv.accept()
                log.info(f"Connection from {addr}")
                try:
                    self._handle_client(conn)
                except Exception as exc:
                    log.error(f"Session error: {exc}")
                finally:
                    conn.close()
                    log.info("Connection closed.\n")

    def serve_once(self) -> None:
        """Accept exactly one connection (useful for scripted demos / tests)."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port))
            srv.listen(1)
            log.info(f"Waiting for one connection on {self.host}:{self.port} …")
            conn, addr = srv.accept()
            log.info(f"Connection from {addr}")
            try:
                self._handle_client(conn)
            finally:
                conn.close()

    # ─────────────────────────────────────────────────────────
    #  Internal handshake + transfer logic
    # ─────────────────────────────────────────────────────────

    def _handle_client(self, conn: socket.socket) -> None:
        aes_key, client_public_key = self._handshake(conn)
        self._receive_file(conn, aes_key, client_public_key)

    def _handshake(self, conn: socket.socket):
        """
        Perform the 4-step cryptographic handshake.

        Returns (aes_key, client_public_key).
        """
        # Step 1 — receive HELLO
        hdr, _ = proto.recv_raw(conn)
        assert hdr["type"] == "HELLO", f"Expected HELLO, got {hdr['type']}"
        nonce_c = hdr["nonce"]
        log.info(f"  [1/4] HELLO received  (client nonce: {nonce_c[:16]}…)")

        # Step 2 — send HELLO_ACK with server public key
        nonce_s = secrets.token_hex(16)
        proto.send_raw(conn, proto.make_hello_ack(nonce_s, self.public_pem))
        log.info(f"  [2/4] HELLO_ACK sent  (server nonce: {nonce_s[:16]}…)")

        # Step 3 — receive KEY_EXCHANGE
        hdr, _ = proto.recv_raw(conn)
        assert hdr["type"] == "KEY_EXCHANGE", f"Expected KEY_EXCHANGE, got {hdr['type']}"

        enc_aes_key = base64.b64decode(hdr["encrypted_aes_key"])
        client_pem  = base64.b64decode(hdr["client_public_key"])
        signature   = base64.b64decode(hdr["signature"])
        recv_nc     = hdr["nonce_c"]
        recv_ns     = hdr["nonce_s"]

        # Verify nonces to prevent replay attacks
        if recv_nc != nonce_c or recv_ns != nonce_s:
            proto.send_raw(conn, proto.make_key_ack(False, "Nonce mismatch — possible replay attack"))
            raise ValueError("Nonce mismatch in KEY_EXCHANGE")

        # Load client public key and verify signature over (nonce_c + nonce_s)
        client_public_key = cu.deserialize_public_key(client_pem)
        signed_data = (nonce_c + nonce_s).encode()
        if not cu.rsa_verify(client_public_key, signed_data, signature):
            proto.send_raw(conn, proto.make_key_ack(False, "Invalid signature"))
            raise ValueError("Client signature verification failed")

        # Decrypt AES session key
        aes_key = cu.rsa_decrypt_key(self.private_key, enc_aes_key)
        log.info(f"  [3/4] KEY_EXCHANGE verified  (AES key: {aes_key.hex()[:16]}…)")

        # Step 4 — send KEY_ACK
        proto.send_raw(conn, proto.make_key_ack(True))
        log.info("  [4/4] KEY_ACK sent — secure channel established.")
        return aes_key, client_public_key

    def _receive_file(self, conn: socket.socket, aes_key: bytes, client_public_key) -> None:
        """Receive FILE_INFO → READY → FILE_DATA chunks → EOF → result."""

        # Receive FILE_INFO
        hdr, _ = proto.recv_raw(conn)
        assert hdr["type"] == "FILE_INFO", f"Expected FILE_INFO, got {hdr['type']}"

        filename     = hdr["filename"]
        expected_size = hdr["filesize"]
        expected_sha = hdr["sha256"]
        enc_meta     = base64.b64decode(hdr["encrypted_meta"])
        meta_nonce   = base64.b64decode(hdr["meta_nonce"])
        sig          = base64.b64decode(hdr["signature"])

        # Verify file metadata signature
        signed_data = (filename + str(expected_size) + expected_sha).encode()
        if not cu.rsa_verify(client_public_key, signed_data, sig):
            proto.send_raw(conn, proto.make_transfer_result(False, "FILE_INFO signature invalid"))
            raise ValueError("FILE_INFO signature verification failed")

        log.info(f"  File incoming: '{filename}'  ({expected_size} bytes)")
        log.info(f"  Expected SHA-256: {expected_sha}")

        # Send READY
        proto.send_raw(conn, proto.make_ready())

        # Receive chunks
        received_chunks: dict[int, bytes] = {}
        while True:
            hdr, payload = proto.recv_raw(conn)
            if hdr["type"] == "EOF":
                total_chunks = hdr["total_chunks"]
                break
            assert hdr["type"] == "FILE_DATA"
            seq        = hdr["seq"]
            chunk_hash = hdr["chunk_hash"]

            # Verify individual chunk hash
            if cu.sha256_bytes(payload) != chunk_hash:
                proto.send_raw(conn, proto.make_transfer_result(False, f"Chunk {seq} hash mismatch"))
                raise ValueError(f"Chunk {seq} integrity check failed")

            received_chunks[seq] = payload

        # Reassemble in order
        raw_ciphertext = b"".join(received_chunks[i] for i in range(total_chunks))

        # The data is: nonce(12) + ciphertext
        nonce      = raw_ciphertext[:12]
        ciphertext = raw_ciphertext[12:]
        plaintext  = cu.aes_decrypt(aes_key, nonce, ciphertext)

        # Verify overall SHA-256 of plaintext
        actual_sha = cu.sha256_bytes(plaintext)
        if actual_sha != expected_sha:
            proto.send_raw(conn, proto.make_transfer_result(False, "SHA-256 mismatch after decryption"))
            raise ValueError(f"Integrity check failed!\n  Expected: {expected_sha}\n  Got:      {actual_sha}")

        # Save file
        out_path = self.output_dir / filename
        out_path.write_bytes(plaintext)
        log.info(f"  ✓ File saved to {out_path}")
        log.info(f"  ✓ SHA-256 verified: {actual_sha}")

        proto.send_raw(conn, proto.make_transfer_result(True))
        log.info("  ✓ TRANSFER_OK sent to client.")


# ─────────────────────────────────────────────────────────────
#  CLI entry point
# ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Secure File Transfer Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--output-dir", default="received_files")
    parser.add_argument("--once", action="store_true", help="Accept one connection then exit")
    args = parser.parse_args()

    server = SecureFileServer(args.host, args.port, args.output_dir)
    if args.once:
        server.serve_once()
    else:
        server.serve_forever()


if __name__ == "__main__":
    main()
