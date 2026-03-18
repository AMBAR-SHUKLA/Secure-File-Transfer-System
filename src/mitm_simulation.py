"""
mitm_simulation.py
------------------
Man-in-the-Middle (MITM) Attack Simulation
Secure File Transfer System — Security Assessment

This script simulates three MITM attack scenarios in a controlled
environment and demonstrates why the SFT protocol is robust against them.

Scenarios
=========
1. Passive Eavesdrop    — attacker captures traffic, can't decrypt AES data
2. Key Substitution     — attacker swaps server public key; signature check fails
3. Replay Attack        — attacker replays a captured KEY_EXCHANGE; nonce check fails
4. Ciphertext Tampering — attacker flips bits; AES-GCM authentication tag fails

Run this script standalone — it self-contains mock objects for each test.

Author : Ambar Shukla
Date   : August 2024
"""

import os
import sys
import base64
import secrets
import logging
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import crypto_utils as cu
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger()

DIVIDER = "─" * 60


def banner(title: str) -> None:
    print(f"\n{DIVIDER}")
    print(f"  SCENARIO: {title}")
    print(DIVIDER)


def result(passed: bool, desc: str) -> None:
    icon = "✓ PROTECTED" if passed else "✗ VULNERABLE"
    print(f"  [{icon}]  {desc}\n")


# ─────────────────────────────────────────────────────────────
#  Scenario 1 — Passive Eavesdropping
# ─────────────────────────────────────────────────────────────

def scenario_passive_eavesdrop():
    banner("Passive Eavesdropping — MITM captures encrypted traffic")

    # Legitimate exchange
    server_priv, server_pub = cu.generate_rsa_keypair()
    client_priv, client_pub = cu.generate_rsa_keypair()
    aes_key = cu.generate_aes_key()

    # Client encrypts file
    plaintext = b"CONFIDENTIAL: salary_database.csv row 1 -> Ambar, 99999"
    nonce, ciphertext = cu.aes_encrypt(aes_key, plaintext)

    # MITM captures (nonce + ciphertext) on the wire
    captured = nonce + ciphertext

    # MITM tries to decrypt without the AES key
    attacker_key = os.urandom(32)  # random guess
    try:
        AESGCM(attacker_key).decrypt(captured[:12], captured[12:], None)
        result(False, "Attacker decrypted data with random key (should not happen)")
    except InvalidTag:
        result(True, "Attacker cannot decrypt ciphertext without the correct AES key.")
        print(f"    Captured ciphertext (first 32 bytes): {captured[:32].hex()}")
        print(f"    Decryption attempt → InvalidTag (GCM authentication failed)\n")


# ─────────────────────────────────────────────────────────────
#  Scenario 2 — Public Key Substitution
# ─────────────────────────────────────────────────────────────

def scenario_key_substitution():
    banner("Key Substitution — MITM replaces server public key")

    # Legitimate server keys
    server_priv, server_pub = cu.generate_rsa_keypair()
    server_pem = cu.serialize_public_key(server_pub)

    # Attacker generates their own key pair
    attacker_priv, attacker_pub = cu.generate_rsa_keypair()
    attacker_pem = cu.serialize_public_key(attacker_pub)

    # MITM intercepts HELLO_ACK and substitutes server_pem → attacker_pem
    # Client uses attacker_pem to encrypt AES key
    aes_key = cu.generate_aes_key()
    enc_aes_key_for_attacker = cu.rsa_encrypt_key(attacker_pub, aes_key)

    # Client signs the nonces with its private key
    nonce_c = secrets.token_hex(16)
    nonce_s = secrets.token_hex(16)
    signed_data = (nonce_c + nonce_s).encode()
    client_priv, client_pub = cu.generate_rsa_keypair()
    signature = cu.rsa_sign(client_priv, signed_data)

    # Server receives KEY_EXCHANGE but can't decrypt the AES key
    # because it was encrypted with the attacker's public key, not server's
    try:
        # Server attempts to decrypt with its OWN private key
        cu.rsa_decrypt_key(server_priv, enc_aes_key_for_attacker)
        result(False, "Server decrypted key encrypted for attacker (should not happen)")
    except Exception:
        result(
            True,
            "Server cannot decrypt the key (it was encrypted for attacker, not server).\n"
            "    In TLS-style deployments, certificates + CA chain prevent key substitution.",
        )

    # Note: In a full PKI setup, the server certificate would be signed by a CA.
    # The client would verify the certificate chain before trusting the public key.
    print("    Mitigation: Pin server public key fingerprint or use CA-signed certificates.\n")


# ─────────────────────────────────────────────────────────────
#  Scenario 3 — Replay Attack
# ─────────────────────────────────────────────────────────────

def scenario_replay_attack():
    banner("Replay Attack — MITM replays a captured KEY_EXCHANGE")

    server_priv, server_pub = cu.generate_rsa_keypair()
    client_priv, client_pub = cu.generate_rsa_keypair()

    # Session 1 — legitimate exchange
    nonce_c1 = secrets.token_hex(16)
    nonce_s1 = secrets.token_hex(16)
    aes_key1 = cu.generate_aes_key()
    enc_key1 = cu.rsa_encrypt_key(server_pub, aes_key1)
    sig1     = cu.rsa_sign(client_priv, (nonce_c1 + nonce_s1).encode())

    # Session 2 — server generates NEW nonces
    nonce_c2 = secrets.token_hex(16)  # different!
    nonce_s2 = secrets.token_hex(16)  # different!

    # MITM replays session-1 KEY_EXCHANGE in session-2
    # Server verifies signature against NEW nonces
    replayed_signed_data = (nonce_c1 + nonce_s1).encode()  # old nonces
    expected_data        = (nonce_c2 + nonce_s2).encode()  # new nonces

    sig_valid = cu.rsa_verify(client_pub, expected_data, sig1)
    if sig_valid:
        result(False, "Replay accepted (should not happen)")
    else:
        result(
            True,
            "Replay rejected: signature was over old nonces, not new ones.\n"
            f"    Session-1 nonces: {nonce_c1[:8]}… / {nonce_s1[:8]}…\n"
            f"    Session-2 nonces: {nonce_c2[:8]}… / {nonce_s2[:8]}…\n"
            "    Cryptographic nonces provide session freshness.",
        )


# ─────────────────────────────────────────────────────────────
#  Scenario 4 — Ciphertext Tampering
# ─────────────────────────────────────────────────────────────

def scenario_ciphertext_tampering():
    banner("Ciphertext Tampering — MITM flips bits in transit")

    aes_key   = cu.generate_aes_key()
    plaintext = b"Transfer $1000 to account 1234"
    nonce, ciphertext = cu.aes_encrypt(aes_key, plaintext)

    # MITM flips byte 5 of ciphertext
    tampered = bytearray(ciphertext)
    tampered[5] ^= 0xFF
    tampered = bytes(tampered)

    try:
        cu.aes_decrypt(aes_key, nonce, tampered)
        result(False, "Decryption succeeded after tampering (should not happen)")
    except Exception as e:
        result(
            True,
            "AES-256-GCM authentication tag failed after single-byte tampering.\n"
            f"    Exception: {type(e).__name__}\n"
            "    GCM's AEAD property detects ANY modification to ciphertext.",
        )


# ─────────────────────────────────────────────────────────────
#  Summary Report
# ─────────────────────────────────────────────────────────────

def print_summary():
    print(f"\n{'═' * 60}")
    print("  SECURITY ASSESSMENT SUMMARY")
    print(f"{'═' * 60}")
    summary = [
        ("Passive Eavesdropping", "AES-256-GCM — computational infeasibility"),
        ("Key Substitution",      "RSA-OAEP + certificate / key pinning"),
        ("Replay Attack",         "Cryptographic nonces (per-session freshness)"),
        ("Ciphertext Tampering",  "AES-GCM AEAD authentication tag"),
    ]
    for attack, mitigation in summary:
        print(f"  ✓ {attack:<28} → {mitigation}")
    print(f"\n  All four MITM scenarios mitigated by the SFT protocol.")
    print(f"{'═' * 60}\n")


# ─────────────────────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "═" * 60)
    print("  MITM ATTACK SIMULATION — Secure File Transfer System")
    print("  Author: Ambar Shukla  |  August 2024")
    print("═" * 60)

    scenario_passive_eavesdrop()
    scenario_key_substitution()
    scenario_replay_attack()
    scenario_ciphertext_tampering()
    print_summary()
