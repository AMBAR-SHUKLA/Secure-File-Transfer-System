"""
demo.py
-------
End-to-end demo: spins up server in a background thread, sends a test file,
then prints the result. No extra setup needed — just:

    python demo.py

Author : Ambar Shukla
Date   : August 2024
"""

import os
import sys
import time
import threading
import tempfile
import logging
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from src.server import SecureFileServer
from src.client import SecureFileClient

logging.basicConfig(level=logging.INFO, format="[DEMO %(levelname)s] %(message)s")
log = logging.getLogger("demo")

TEST_PORT = 19999
SAMPLE_CONTENT = b"""\
Project: Secure File Transfer System
Author : Ambar Shukla
Date   : August 2024

This file was transferred end-to-end using:
  - AES-256-GCM (symmetric encryption)
  - RSA-2048 / OAEP (key exchange)
  - RSA-PSS / SHA-256 (digital signature)
  - SHA-256 (integrity hash)
  - Per-session nonces (replay protection)

If you can read this, the transfer succeeded and decryption is working!
"""


def run_demo():
    # Create a temp directory for received files
    with tempfile.TemporaryDirectory() as tmpdir:
        # Write a sample file to send
        send_dir  = Path(tmpdir) / "send"
        recv_dir  = Path(tmpdir) / "recv"
        send_dir.mkdir(); recv_dir.mkdir()
        sample = send_dir / "sample_transfer.txt"
        sample.write_bytes(SAMPLE_CONTENT)

        # Start server in background thread
        server = SecureFileServer(host="127.0.0.1", port=TEST_PORT, output_dir=str(recv_dir))
        t = threading.Thread(target=server.serve_once, daemon=True)
        t.start()
        time.sleep(0.3)  # give server a moment to bind

        # Run client
        client = SecureFileClient(host="127.0.0.1", port=TEST_PORT)
        client.send_file(str(sample))

        t.join(timeout=5)

        # Verify output
        received = recv_dir / "sample_transfer.txt"
        assert received.exists(), "Received file not found!"
        assert received.read_bytes() == SAMPLE_CONTENT, "Content mismatch!"

        log.info("━" * 50)
        log.info("DEMO COMPLETE — file transferred, decrypted, and verified ✓")
        log.info("━" * 50)


if __name__ == "__main__":
    run_demo()
