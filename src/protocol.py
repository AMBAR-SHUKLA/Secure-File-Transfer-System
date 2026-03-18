"""
protocol.py
-----------
Wire-level protocol for the Secure File Transfer System.

Handshake sequence
==================

  CLIENT                          SERVER
  ──────                          ──────
  1.  HELLO  (version + nonce_c)  ──►
                                  ◄── 2.  HELLO_ACK (nonce_s + server PEM)
  3.  KEY_EXCHANGE (enc_aes_key,
       client PEM, signature)     ──►
                                  ◄── 4.  KEY_ACK / KEY_REJECT
  5.  FILE_INFO  (name, size,
       sha256, enc+signed)        ──►
                                  ◄── 6.  READY
  7.  FILE_DATA  (chunks)         ──►
  8.  EOF                         ──►
                                  ◄── 9.  TRANSFER_OK / TRANSFER_FAIL

All messages are length-prefixed (4-byte big-endian uint32) followed by
JSON-encoded metadata, then an optional raw binary payload.

  ┌───────────────┬──────────────────────────────┬─────────────┐
  │  4 B (uint32) │  JSON header (variable)      │  payload    │
  │  header len   │  { "type": ..., ... }        │  (optional) │
  └───────────────┴──────────────────────────────┴─────────────┘

Author : Ambar Shukla
Date   : August 2024
"""

import json
import struct
import base64
import socket
from typing import Any

PROTOCOL_VERSION = "SFT/1.0"
CHUNK_SIZE = 4096  # bytes per FILE_DATA chunk


# ─────────────────────────────────────────────────────────────
#  Low-level socket I/O helpers
# ─────────────────────────────────────────────────────────────

def send_raw(sock: socket.socket, header: dict, payload: bytes = b"") -> None:
    """
    Send a framed message.
      • Serialize *header* to JSON
      • Prefix with 4-byte length of header JSON
      • Then append raw *payload* bytes
    """
    header_bytes = json.dumps(header).encode("utf-8")
    frame = struct.pack(">I", len(header_bytes)) + header_bytes + payload
    sock.sendall(frame)


def recv_raw(sock: socket.socket) -> tuple[dict, bytes]:
    """
    Receive a framed message.
    Returns (header_dict, payload_bytes).
    Raises ConnectionError on premature close.
    """
    raw_len = _recv_exactly(sock, 4)
    header_len = struct.unpack(">I", raw_len)[0]
    header_bytes = _recv_exactly(sock, header_len)
    header = json.loads(header_bytes.decode("utf-8"))

    payload_len = header.get("payload_len", 0)
    payload = _recv_exactly(sock, payload_len) if payload_len > 0 else b""
    return header, payload


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    """Read exactly *n* bytes from socket, raising ConnectionError on EOF."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Socket closed before expected bytes received.")
        buf += chunk
    return buf


# ─────────────────────────────────────────────────────────────
#  Message constructors
# ─────────────────────────────────────────────────────────────

def make_hello(nonce: str) -> dict:
    return {"type": "HELLO", "version": PROTOCOL_VERSION, "nonce": nonce}


def make_hello_ack(nonce_s: str, server_public_pem: bytes) -> dict:
    return {
        "type": "HELLO_ACK",
        "version": PROTOCOL_VERSION,
        "nonce": nonce_s,
        "server_public_key": base64.b64encode(server_public_pem).decode(),
        "payload_len": 0,
    }


def make_key_exchange(
    encrypted_aes_key: bytes,
    client_public_pem: bytes,
    signature: bytes,
    nonce_c: str,
    nonce_s: str,
) -> dict:
    return {
        "type": "KEY_EXCHANGE",
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode(),
        "client_public_key": base64.b64encode(client_public_pem).decode(),
        "signature": base64.b64encode(signature).decode(),
        "nonce_c": nonce_c,
        "nonce_s": nonce_s,
        "payload_len": 0,
    }


def make_key_ack(success: bool, reason: str = "") -> dict:
    return {"type": "KEY_ACK" if success else "KEY_REJECT", "reason": reason}


def make_file_info(
    filename: str,
    filesize: int,
    sha256: str,
    encrypted_meta: bytes,
    nonce: bytes,
    signature: bytes,
) -> dict:
    return {
        "type": "FILE_INFO",
        "filename": filename,
        "filesize": filesize,
        "sha256": sha256,
        "encrypted_meta": base64.b64encode(encrypted_meta).decode(),
        "meta_nonce": base64.b64encode(nonce).decode(),
        "signature": base64.b64encode(signature).decode(),
        "payload_len": 0,
    }


def make_ready() -> dict:
    return {"type": "READY"}


def make_file_chunk(seq: int, data: bytes, chunk_hash: str) -> dict:
    return {
        "type": "FILE_DATA",
        "seq": seq,
        "chunk_hash": chunk_hash,
        "payload_len": len(data),
    }


def make_eof(total_chunks: int) -> dict:
    return {"type": "EOF", "total_chunks": total_chunks}


def make_transfer_result(success: bool, reason: str = "") -> dict:
    return {
        "type": "TRANSFER_OK" if success else "TRANSFER_FAIL",
        "reason": reason,
    }
