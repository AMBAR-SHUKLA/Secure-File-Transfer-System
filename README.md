# 🔐 Secure File Transfer System

> End-to-end encrypted file transfer over TCP using AES-256-GCM, RSA-2048, and SHA-256.

**Author:** Ambar Shukla · B.Tech CSE (Cybersecurity) · Lovely Professional University  
**Date:** August 2024 · Registration: 12221174

---

## Overview

This project implements a secure, production-grade file transfer system from scratch using Python's `cryptography` library and raw TCP sockets. It demonstrates applied cryptography concepts including symmetric/asymmetric encryption, digital signatures, authenticated encryption, and protocol design.

### What it does

- Transfers files over TCP with **AES-256-GCM** symmetric encryption
- Performs **RSA-2048 / OAEP** asymmetric key exchange so the AES session key is never sent in plaintext
- Signs all handshake messages and file metadata with **RSA-PSS / SHA-256** digital signatures
- Verifies file integrity with **SHA-256** hashing (both per-chunk and end-to-end)
- Uses **128-bit cryptographic nonces** per session to prevent replay attacks
- Simulates a **Man-in-the-Middle (MITM)** attack in a controlled environment to validate robustness

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.11+ |
| Cryptography | `cryptography` (OpenSSL-backed) |
| Symmetric Encryption | AES-256-GCM |
| Key Exchange | RSA-2048 / OAEP |
| Digital Signatures | RSA-PSS / SHA-256 |
| Integrity Hashing | SHA-256 |
| Transport | TCP Sockets |
| Testing | pytest |

---

## Project Structure

```
secure-file-transfer/
├── src/
│   ├── crypto_utils.py        # AES-256, RSA, SHA-256 primitives
│   ├── protocol.py            # Wire protocol: framing, message types
│   ├── server.py              # Secure file receiver (TCP server)
│   ├── client.py              # Secure file sender (TCP client)
│   └── mitm_simulation.py    # MITM attack simulation & analysis
├── tests/
│   └── test_crypto.py         # Unit + integration tests (pytest)
├── docs/
│   └── security_assessment_report.md
├── demo.py                    # One-command end-to-end demo
├── requirements.txt
└── README.md
```

---

## Cryptographic Protocol

### Handshake Sequence

```
CLIENT                              SERVER
──────                              ──────
1. HELLO  (version, nonce_c)   ──►
                                ◄── 2. HELLO_ACK (nonce_s, server_pub_key_PEM)
3. KEY_EXCHANGE
   (RSA-OAEP(aes_key),
    client_pub_key_PEM,
    RSA-PSS_sig(nonce_c ‖ nonce_s)) ──►
                                ◄── 4. KEY_ACK
5. FILE_INFO  (name, size,
    sha256, sig)                ──►
                                ◄── 6. READY
7. FILE_DATA chunks             ──►
8. EOF                          ──►
                                ◄── 9. TRANSFER_OK / TRANSFER_FAIL
```

### Security Properties

| Property | Mechanism |
|---|---|
| Confidentiality | AES-256-GCM encrypts all file data |
| Key Confidentiality | AES session key wrapped with RSA-OAEP (2048-bit) |
| Authenticity | RSA-PSS signatures on handshake + file metadata |
| Integrity | SHA-256 per-chunk + end-to-end after decryption |
| Replay Protection | Fresh 128-bit nonces per session, bound via signature |
| Tamper Detection | AES-GCM authentication tag (AEAD — 128-bit tag) |

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the demo (no setup needed)

```bash
python demo.py
```

This starts a server thread, sends a test file, and verifies it arrived intact.

### 3. Run server and client manually

**Terminal 1 — start the server:**
```bash
python src/server.py --host 127.0.0.1 --port 9999 --output-dir ./received_files
```

**Terminal 2 — send a file:**
```bash
python src/client.py path/to/your/file.txt --host 127.0.0.1 --port 9999
```

### 4. Run the MITM attack simulation

```bash
python src/mitm_simulation.py
```

Expected output:
```
SCENARIO: Passive Eavesdropping
  [✓ PROTECTED]  Attacker cannot decrypt ciphertext without the correct AES key.

SCENARIO: Key Substitution
  [✓ PROTECTED]  Server cannot decrypt the key (it was encrypted for attacker, not server).

SCENARIO: Replay Attack
  [✓ PROTECTED]  Replay rejected: signature was over old nonces, not new ones.

SCENARIO: Ciphertext Tampering
  [✓ PROTECTED]  AES-256-GCM authentication tag failed after single-byte tampering.
```

### 5. Run tests

```bash
python -m pytest tests/ -v
```

---

## MITM Attack Simulation Details

The `mitm_simulation.py` script demonstrates four attack scenarios:

| Scenario | Attack | Defence | Outcome |
|---|---|---|---|
| Passive Eavesdrop | Capture ciphertext, try random key | AES-256-GCM | `InvalidTag` — cannot decrypt |
| Key Substitution | Replace server PEM with attacker's | RSA-OAEP | Server can't decrypt key |
| Replay Attack | Replay Session 1 KEY_EXCHANGE in Session 2 | Nonces + RSA-PSS | Signature mismatch |
| Ciphertext Tampering | Flip one bit in FILE_DATA chunk | AES-GCM AEAD | `InvalidTag` |

See [`docs/security_assessment_report.md`](docs/security_assessment_report.md) for the full analysis and remediation recommendations.

---

## Key Design Decisions

**Why AES-256-GCM over AES-256-CBC?**  
GCM provides authenticated encryption (AEAD) — it simultaneously encrypts AND produces an authentication tag. Unlike CBC, there's no need for a separate HMAC. Any modification to the ciphertext (even a single bit) causes decryption to fail with `InvalidTag`.

**Why RSA-OAEP over RSA-PKCS1v1.5?**  
OAEP is provably secure in the random oracle model. PKCS#1 v1.5 is vulnerable to Bleichenbacher padding oracle attacks.

**Why RSA-PSS for signatures?**  
PSS (Probabilistic Signature Scheme) is the modern, provably secure RSA signature scheme. PKCS#1 v1.5 signatures can be vulnerable to hash-length extension attacks.

**Why per-session nonces?**  
Each session generates fresh 128-bit random nonces (`nonce_c` and `nonce_s`). The client's KEY_EXCHANGE signature is computed over `nonce_c ‖ nonce_s`, so a replay from any previous session will produce a signature that doesn't match the current session's nonces.

---

## Limitations & Future Work

- **No PKI / CA** — server's public key is trusted on first use (TOFU). Production systems should use certificate chains.
- **Single-threaded server** — one connection at a time. Adding `threading.Thread` per connection is straightforward.
- **No forward secrecy** — static RSA keys. Use ECDHE (X25519) for ephemeral key exchange in production.
- **No TLS** — this is a learning/research implementation. For production file transfer, use TLS 1.3.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

*Capstone project — B.Tech CSE (Cybersecurity) · Lovely Professional University · 2024*
