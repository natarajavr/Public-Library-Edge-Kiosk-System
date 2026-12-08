"""
aes_hmac.py — AES-256-GCM authenticated encryption + HMAC-SHA256 Encrypt-then-MAC (Steps 2 & 3).

Academic Note:
- Uses real AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) for
  confidentiality and integrity, PLUS an explicit outer HMAC-SHA256 tag over
  (nonce || ciphertext) in an Encrypt-then-MAC construction so the edge server
  can verify authenticity *before* storing or attempting decryption, without
  needing the AES decryption key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any, Dict, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Shared symmetric demo keys (in production, provisioned per-kiosk via HSM / mTLS)
DEFAULT_AES_KEY = hashlib.sha256(b"libraedge-kiosk-aes256-master-key-2026").digest()
DEFAULT_HMAC_KEY = hashlib.sha256(b"libraedge-kiosk-hmac-sha256-key-2026").digest()


def encrypt_and_mac(
    payload: Dict[str, Any],
    aes_key: bytes = DEFAULT_AES_KEY,
    hmac_key: bytes = DEFAULT_HMAC_KEY,
) -> Dict[str, str]:
    """
    Step 2: Encrypt borrowing record JSON with AES-256-GCM and compute
    an HMAC-SHA256 tag over (nonce + ciphertext) [Encrypt-then-MAC].
    """
    plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
    nonce = os.urandom(12)  # 96-bit GCM nonce
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    ciphertext_b64 = base64.b64encode(ciphertext).decode("ascii")

    mac_input = nonce + ciphertext
    hmac_hex = hmac.new(hmac_key, mac_input, hashlib.sha256).hexdigest()

    return {
        "nonce_b64": nonce_b64,
        "ciphertext_b64": ciphertext_b64,
        "hmac_hex": hmac_hex,
    }


def verify_hmac(
    nonce_b64: str,
    ciphertext_b64: str,
    hmac_hex: str,
    hmac_key: bytes = DEFAULT_HMAC_KEY,
) -> bool:
    """
    Step 3: Edge verifies HMAC-SHA256 first (constant-time comparison) before
    storing any record. Rejects tampered ciphertexts or nonces immediately.
    """
    try:
        nonce = base64.b64decode(nonce_b64.encode("ascii"))
        ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"))
    except Exception:
        return False

    expected_mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_mac, hmac_hex or "")


def decrypt_aes_gcm(
    nonce_b64: str,
    ciphertext_b64: str,
    aes_key: bytes = DEFAULT_AES_KEY,
) -> Dict[str, Any]:
    """
    Decrypt a verified AES-256-GCM borrowing record (authorized librarian side only).
    """
    nonce = base64.b64decode(nonce_b64.encode("ascii"))
    ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"))
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))
