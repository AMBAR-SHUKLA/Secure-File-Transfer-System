"""
crypto_utils.py
---------------
Core cryptographic primitives for the Secure File Transfer System.

Implements:
  - AES-256-GCM symmetric encryption/decryption
  - RSA-2048 asymmetric key generation, encryption, decryption
  - SHA-256 file integrity hashing
  - Digital signature (sign / verify) using RSA-PSS

Author : Ambar Shukla
Date   : August 2024
"""

import os
import hashlib
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
from cryptography.exceptions import InvalidSignature


# ─────────────────────────────────────────────────────────────
#  AES-256-GCM  (symmetric, authenticated encryption)
# ─────────────────────────────────────────────────────────────

def generate_aes_key() -> bytes:
    """Generate a random 256-bit (32-byte) AES key."""
    return os.urandom(32)


def aes_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt *plaintext* with AES-256-GCM.

    Returns
    -------
    nonce      : 12-byte random nonce (must be sent with ciphertext)
    ciphertext : encrypted + authenticated bytes (includes 16-byte GCM tag)
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext.

    Raises cryptography.exceptions.InvalidTag if authentication fails
    (detects tampering / wrong key).
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)


# ─────────────────────────────────────────────────────────────
#  RSA-2048  (asymmetric key exchange + digital signatures)
# ─────────────────────────────────────────────────────────────

def generate_rsa_keypair(key_size: int = 2048) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate an RSA private / public key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def serialize_public_key(public_key: RSAPublicKey) -> bytes:
    """Serialize RSA public key to PEM bytes (safe to transmit)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def deserialize_public_key(pem_data: bytes) -> RSAPublicKey:
    """Load an RSA public key from PEM bytes."""
    return serialization.load_pem_public_key(pem_data)


def rsa_encrypt_key(public_key: RSAPublicKey, aes_key: bytes) -> bytes:
    """
    Encrypt the AES session key with the recipient's RSA public key (OAEP).
    Only the holder of the matching private key can decrypt it.
    """
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt_key(private_key: RSAPrivateKey, encrypted_key: bytes) -> bytes:
    """Decrypt the AES session key using RSA private key (OAEP)."""
    return private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_sign(private_key: RSAPrivateKey, data: bytes) -> bytes:
    """
    Sign *data* with RSA-PSS + SHA-256.
    Returns the raw signature bytes.
    """
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_verify(public_key: RSAPublicKey, data: bytes, signature: bytes) -> bool:
    """
    Verify an RSA-PSS signature.
    Returns True if valid, False if tampered / wrong key.
    """
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


# ─────────────────────────────────────────────────────────────
#  SHA-256  (integrity hashing)
# ─────────────────────────────────────────────────────────────

def sha256_file(filepath: str) -> str:
    """
    Compute SHA-256 digest of a file.
    Reads in 64 KiB chunks to handle large files without loading into RAM.
    Returns hex-encoded digest string.
    """
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 digest of raw bytes. Returns hex string."""
    return hashlib.sha256(data).hexdigest()


def verify_integrity(data: bytes, expected_hash: str) -> bool:
    """Return True if SHA-256(data) matches *expected_hash*."""
    return sha256_bytes(data) == expected_hash
