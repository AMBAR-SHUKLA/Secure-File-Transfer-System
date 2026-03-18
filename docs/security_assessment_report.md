# Security Assessment Report
## Secure File Transfer System — MITM Attack Simulation
**Author:** Ambar Shukla | **Date:** August 2024 | **Reg No:** 12221174  
**Institution:** Lovely Professional University — B.Tech CSE (Cybersecurity)

---

## 1. Executive Summary

This report documents a controlled Man-in-the-Middle (MITM) attack simulation conducted against the Secure File Transfer System (SFT). Four distinct attack vectors were tested in a sandboxed Python environment. All four attacks were **successfully mitigated** by the protocol's layered defences.

---

## 2. System Overview

The SFT system transfers files over TCP sockets with the following cryptographic stack:

| Layer | Primitive | Purpose |
|---|---|---|
| Confidentiality | AES-256-GCM | File encryption |
| Key Exchange | RSA-2048 / OAEP | Protecting the AES session key |
| Authentication | RSA-PSS / SHA-256 | Digital signatures on metadata |
| Integrity | SHA-256 | End-to-end file hash verification |
| Replay Protection | 128-bit nonces | Per-session freshness |

---

## 3. Threat Model

The attacker is assumed to have:
- Full network access (can read, modify, and inject TCP packets)
- A copy of the codebase (Kerckhoffs's principle — security must not rely on secrecy of the algorithm)

The attacker does **not** have:
- Access to any private keys
- The ability to break AES-256 or RSA-2048 in polynomial time

---

## 4. Attack Scenarios & Results

### 4.1 Passive Eavesdropping

**Attack:** The adversary passively captures all TCP traffic between client and server.

**Expected outcome:** The AES session key is RSA-encrypted; the ciphertext is opaque without it.

**Observation:** Attempting decryption with a random 256-bit key throws `InvalidTag` — AES-GCM's authentication prevents even partial plaintext recovery.

**Result:** ✅ **MITIGATED** — AES-256-GCM provides IND-CCA2 security; brute-forcing a 256-bit key requires 2²⁵⁶ operations (computationally infeasible).

---

### 4.2 Public Key Substitution

**Attack:** During the HELLO_ACK phase, the attacker intercepts the server's PEM-encoded public key and substitutes their own.

**Expected outcome:** The client encrypts the AES key for the attacker's public key. The server receives a ciphertext it cannot decrypt.

**Observation:** `server_priv.decrypt(enc_key_for_attacker)` raises `ValueError`. The transfer halts at KEY_EXCHANGE.

**Result:** ✅ **MITIGATED** — RSA-OAEP ensures only the holder of the matching private key can recover the AES session key.

**Recommended hardening:** Deploy server certificate signed by a trusted CA (e.g., self-signed CA for internal use). Client should verify certificate fingerprint before trusting the public key.

---

### 4.3 Replay Attack

**Attack:** The attacker records a valid KEY_EXCHANGE message from Session 1 and replays it during Session 2.

**Expected outcome:** The RSA-PSS signature embedded in the KEY_EXCHANGE was computed over `nonce_c ‖ nonce_s` for Session 1. Session 2 generates fresh nonces.

**Observation:** `rsa_verify(client_pub, session2_nonces, session1_signature)` returns `False`. The server rejects the message.

**Result:** ✅ **MITIGATED** — Cryptographic nonces tie each KEY_EXCHANGE to exactly one session. A replayed signature will always fail because the nonces don't match.

---

### 4.4 Ciphertext Tampering

**Attack:** The attacker intercepts a FILE_DATA chunk and flips a single bit (XOR with 0xFF).

**Expected outcome:** AES-GCM's 128-bit authentication tag covers the entire ciphertext. Any modification invalidates the tag.

**Observation:** `aes_decrypt()` raises `cryptography.exceptions.InvalidTag` on the tampered byte.

**Result:** ✅ **MITIGATED** — AES-GCM is an Authenticated Encryption with Associated Data (AEAD) scheme. Bit-flipping is detectable with overwhelming probability (2⁻¹²⁸ false-positive rate).

---

## 5. Defence-in-Depth Summary

```
Attack Vector          │ Primary Defence          │ Secondary Defence
───────────────────────┼──────────────────────────┼───────────────────────────
Passive Eavesdrop      │ AES-256-GCM              │ RSA-encrypted key exchange
Key Substitution       │ RSA-OAEP asymmetry       │ Certificate / key pinning
Replay Attack          │ Per-session nonces       │ RSA-PSS binding
Ciphertext Tampering   │ AES-GCM AEAD tag         │ SHA-256 file hash
```

---

## 6. Remediation Recommendations

1. **Certificate infrastructure** — Issue server certificates from an internal CA. Clients validate the certificate chain to prevent key substitution without requiring out-of-band key distribution.

2. **Session expiry** — Add a timestamp to the HELLO message and reject sessions older than N seconds. Strengthens replay protection beyond nonces alone.

3. **Forward Secrecy** — Replace static RSA key exchange with ephemeral Diffie-Hellman (ECDHE) so that compromise of the server's long-term RSA key does not decrypt past sessions.

4. **Chunk-level AEAD** — Currently each chunk carries a SHA-256 hash. Replacing with AES-GCM per-chunk (with a chunk sequence number as AAD) would additionally prevent chunk reordering attacks.

5. **Rate Limiting & Connection Logging** — Server should log all connection attempts and reject IPs after N failed handshakes within a time window to resist brute-force key-guessing.

---

## 7. Conclusion

The four simulated MITM attack scenarios demonstrate that the SFT protocol's layered cryptographic design provides robust protection against both passive and active adversaries. The combination of AES-256-GCM, RSA-2048, digital signatures, and cryptographic nonces collectively ensures **confidentiality, integrity, authenticity, and freshness** for all transferred files.

---

*Report generated as part of the Secure File Transfer System capstone project.*  
*Ambar Shukla | Registration: 12221174 | LPU B.Tech CSE Cybersecurity*
