"""
ibe.py — Identity-Based Encryption (IBE) for temporary reader identities (Step 4).

Kiosks encrypt a short-lived session wrap key to temporary user identities such as:
    "reader-tmp-a1b2c3@branchCentral#2026-12"

Academic Simplification Note:
- A production IBE scheme uses Boneh-Franklin pairing-based cryptography (bilinear
  pairings over elliptic curves, e.g., Tate/Weil pairings) so any sender can encrypt
  knowing only the public parameters and the recipient's identity string.
- For this educational Python demo without heavy pairing C-extensions, a Private Key
  Generator (PKG) master secret derives per-identity 256-bit keys deterministically
  using HKDF-SHA256, and wraps the data with AES-256-GCM.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# PKG Master Secret (kept solely by the trusted Library Key Authority)
_PKG_MASTER_SECRET = b"libraedge-pkg-master-secret-boneh-franklin-sim-2026"
_PKG_SALT = b"libraedge-ibe-hkdf-salt-v1"


def extract_identity_key(identity: str) -> bytes:
    """
    Step 4: PKG extracts the private decryption key for a temporary IBE identity
    (e.g., 'reader-tmp-9f41c0@branchNorth#2026-12') via HKDF-SHA256.
    In production, this corresponds to d_ID = s * H1(ID) in Boneh-Franklin IBE.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_PKG_SALT,
        info=f"ibe-id:{identity}".encode("utf-8"),
    )
    return hkdf.derive(_PKG_MASTER_SECRET)


def ibe_encrypt(identity: str, payload: Dict[str, Any]) -> Dict[str, str]:
    """
    Step 4: Encrypt a payload directly to a temporary reader identity string.
    """
    id_key = extract_identity_key(identity)
    nonce = os.urandom(12)
    plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
    ct = AESGCM(id_key).encrypt(nonce, plaintext, identity.encode("utf-8"))
    return {
        "ibe_identity": identity,
        "ibe_nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ibe_ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "scheme": "HKDF-Sim-IBE (production: Boneh-Franklin pairing IBE)",
    }


def ibe_decrypt(
    identity: str,
    ibe_nonce_b64: str,
    ibe_ciphertext_b64: str,
    identity_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Decrypt an IBE-encrypted bundle using the extracted identity key.
    """
    key = identity_key if identity_key is not None else extract_identity_key(identity)
    nonce = base64.b64decode(ibe_nonce_b64.encode("ascii"))
    ct = base64.b64decode(ibe_ciphertext_b64.encode("ascii"))
    pt = AESGCM(key).decrypt(nonce, ct, identity.encode("utf-8"))
    return json.loads(pt.decode("utf-8"))
