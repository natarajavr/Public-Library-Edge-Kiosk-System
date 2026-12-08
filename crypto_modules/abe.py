"""
abe.py — Attribute-Based Encryption (ABE) access control: "Librarian AND Branch" (Step 5).

Enforces the access policy:
    role == "Librarian" AND branch == <record_branch>

Academic Simplification Note:
- Production Ciphertext-Policy ABE (CP-ABE, e.g., Bethencourt-Sahai-Waters) uses
  bilinear pairings and linear secret-sharing schemes (LSSS) over access trees.
- This educational simulation binds cryptographic decryption keys to attribute
  pairs {role, branch} via HKDF-SHA256 from an ABE Authority Master Key. Only a
  user holding an authentic key for BOTH role="Librarian" and the matching branch
  can derive the policy key and decrypt the record; all others are denied.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_ABE_MASTER_KEY = b"libraedge-cpabe-authority-master-2026"
_ABE_AUTH_SECRET = b"libraedge-cpabe-key-binding-hmac-2026"


def _derive_policy_key(required_role: str, required_branch: str) -> bytes:
    """Derive the 256-bit key corresponding to policy (Role AND Branch)."""
    policy_str = f"role={required_role}&branch={required_branch}"
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"libraedge-abe-policy-v1",
        info=policy_str.encode("utf-8"),
    )
    return hkdf.derive(_ABE_MASTER_KEY)


def issue_user_key(role: str, branch: str) -> Dict[str, Any]:
    """
    Step 5: Issue an attribute-bound decryption key to a user.
    Only keys with role='Librarian' and matching branch receive the matching
    policy decryption material.
    """
    role_clean = (role or "Guest").strip()
    branch_clean = (branch or "Central").strip()

    # Cryptographic attribute binding signature
    attr_payload = f"{role_clean}|{branch_clean}".encode("utf-8")
    attr_mac = hmac.new(_ABE_AUTH_SECRET, attr_payload, hashlib.sha256).hexdigest()

    # Only embed the branch policy key if the key actually satisfies role=='Librarian'
    policy_key_b64 = ""
    if role_clean == "Librarian":
        pk = _derive_policy_key("Librarian", branch_clean)
        policy_key_b64 = base64.b64encode(pk).decode("ascii")

    return {
        "attributes": {"role": role_clean, "branch": branch_clean},
        "attr_signature": attr_mac,
        "policy_key_b64": policy_key_b64,
    }


def encrypt_with_policy(payload: Dict[str, Any], branch: str) -> Dict[str, Any]:
    """
    Step 5: Encrypt borrowing summary under policy: (role=Librarian AND branch=<branch>).
    """
    policy_key = _derive_policy_key("Librarian", branch)
    nonce = os.urandom(12)
    policy_label = f"Librarian AND Branch:{branch}"
    plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
    ct = AESGCM(policy_key).encrypt(nonce, plaintext, policy_label.encode("utf-8"))

    return {
        "policy": policy_label,
        "required_role": "Librarian",
        "required_branch": branch,
        "abe_nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "abe_ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_with_abe(abe_bundle: Dict[str, Any], user_key: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 5: Attempt ABE decryption with a user's attribute-bound key.
    Returns structured {'allowed': True/False, ...} for UI demonstration.
    """
    attrs = user_key.get("attributes", {})
    role = attrs.get("role", "")
    user_branch = attrs.get("branch", "")
    req_role = abe_bundle.get("required_role", "Librarian")
    req_branch = abe_bundle.get("required_branch", "Central")

    # Verify attribute signature authenticity
    expected_sig = hmac.new(
        _ABE_AUTH_SECRET, f"{role}|{user_branch}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, user_key.get("attr_signature", "")):
        return {
            "allowed": False,
            "policy": abe_bundle.get("policy"),
            "user_attributes": attrs,
            "reason": "Invalid or forged ABE attribute key signature.",
        }

    # Check policy: Librarian AND matching Branch
    if role != req_role or user_branch != req_branch:
        reasons = []
        if role != req_role:
            reasons.append(f"role '{role}' != required '{req_role}'")
        if user_branch != req_branch:
            reasons.append(f"branch '{user_branch}' != required '{req_branch}'")
        return {
            "allowed": False,
            "policy": abe_bundle.get("policy"),
            "user_attributes": attrs,
            "reason": "Policy denied (" + ", ".join(reasons) + ").",
        }

    try:
        policy_key = base64.b64decode(user_key["policy_key_b64"].encode("ascii"))
        nonce = base64.b64decode(abe_bundle["abe_nonce_b64"].encode("ascii"))
        ct = base64.b64decode(abe_bundle["abe_ciphertext_b64"].encode("ascii"))
        aad = abe_bundle["policy"].encode("utf-8")
        plaintext = AESGCM(policy_key).decrypt(nonce, ct, aad)
        return {
            "allowed": True,
            "policy": abe_bundle.get("policy"),
            "user_attributes": attrs,
            "plaintext": json.loads(plaintext.decode("utf-8")),
            "reason": "Attributes satisfy 'Librarian AND Branch' policy.",
        }
    except Exception as exc:
        return {
            "allowed": False,
            "policy": abe_bundle.get("policy"),
            "user_attributes": attrs,
            "reason": f"Cryptographic decryption failed: {exc}",
        }
