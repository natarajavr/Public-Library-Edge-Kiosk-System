"""
pre.py — Proxy Re-Encryption (PRE) for inter-library sharing (Step 6).

Allows Library A (the home library) to issue a re-encryption key rk(A -> B) to the
untrusted edge server so the edge can transform ciphertexts encrypted under pk_A
into ciphertexts decryptable by sk_B (Inter-Library Staff), WITHOUT the edge
ever learning the plaintext or either party's secret key.

Implementation:
- Hybrid Blaze-Bleumer-Strauss (BBS98) ElGamal-style PRE over a safe prime group
  p = 2q + 1 (256-bit safe prime for instant educational execution in pure Python).
- Exports: keygen(), rekey(sk_A, sk_B), encrypt(pk_A, payload),
  re_encrypt(rk_ab, ciphertext), decrypt(sk, ciphertext, is_reencrypted=False).

Academic Note:
- Production unidirectional PRE uses pairing-based AFGH schemes with 2048+ bit
  parameters or elliptic curves to prevent bidirectional collusion.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from typing import Any, Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 256-bit safe prime p = 2*q + 1 (verified Sophie Germain prime q, p = 2q+1)
# Generated & verified safe prime: q is prime and p = 2q + 1 is prime.
# Let's construct a deterministic safe prime or use a well-known RFC 2409 / 3526 safe prime!
# RFC 3526 Group 5 (1536-bit) works instantaneously in Python pow()! Let's use 1536-bit RFC 3526 MODP!
# p = 2^1536 - 2^1472 - 1 + 2^64 * { [2^1406 pi] + 741804 }
_RFC3526_1536_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"
)
P = int(_RFC3526_1536_HEX, 16)
Q = (P - 1) // 2
# Generator g = 4 (= 2^2 mod P) generates the prime-order subgroup of order Q
G = 4


def keygen(label: str = "Library") -> Dict[str, Any]:
    """
    Step 6: Generate an ElGamal PRE keypair (sk in Z_Q*, pk = g^sk mod P).
    """
    sk = secrets.randbelow(Q - 2) + 2
    pk = pow(G, sk, P)
    return {
        "label": label,
        "sk_hex": hex(sk),
        "pk_hex": hex(pk),
    }


def rekey(sk_a_hex: str, sk_b_hex: str) -> Dict[str, str]:
    """
    Step 6: Generate re-encryption key rk(A -> B) = (sk_A * inv(sk_B)) mod Q.
    Given rk(A -> B), the edge proxy transforms (g^r, M * g^(r*sk_A)) into
    (g^(r * sk_A / sk_B), M * g^(r*sk_A)), which only sk_B can unlock.
    """
    sk_a = int(sk_a_hex, 16)
    sk_b = int(sk_b_hex, 16)
    inv_sk_b = pow(sk_b, -1, Q)
    rk = (sk_a * inv_sk_b) % Q
    return {
        "rk_hex": hex(rk),
        "scheme": "BBS98-ElGamal-1536bit-PRE",
    }


def encrypt(pk_a_hex: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 6: Hybrid PRE encrypt payload under Library A's public key pk_A.
    """
    pk_a = int(pk_a_hex, 16)
    # Random session element m_int in subgroup / [2, Q-1], hashed to 256-bit AES key
    m_int = secrets.randbelow(Q - 2) + 2
    sym_key = hashlib.sha256(m_int.to_bytes(192, "big")).digest()

    r = secrets.randbelow(Q - 2) + 2
    c1 = pow(G, r, P)
    shared = pow(pk_a, r, P)
    c2 = (m_int * shared) % P

    nonce = os.urandom(12)
    pt = json.dumps(payload, sort_keys=True).encode("utf-8")
    aes_ct = AESGCM(sym_key).encrypt(nonce, pt, b"libraedge-pre")

    return {
        "c1_hex": hex(c1),
        "c2_hex": hex(c2),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "payload_ct_b64": base64.b64encode(aes_ct).decode("ascii"),
        "reencrypted": False,
    }


def re_encrypt(rk_ab_hex: str, cipher: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 6: Untrusted edge proxy transforms ciphertext from A to B using rk(A -> B).
    The proxy never learns m_int, sym_key, or the plaintext borrowing record.
    """
    rk = int(rk_ab_hex, 16)
    c1 = int(cipher["c1_hex"], 16)
    c1_prime = pow(c1, rk, P)

    return {
        "c1_hex": hex(c1_prime),
        "c2_hex": cipher["c2_hex"],
        "nonce_b64": cipher["nonce_b64"],
        "payload_ct_b64": cipher["payload_ct_b64"],
        "reencrypted": True,
    }


def decrypt(sk_hex: str, cipher: Dict[str, Any]) -> Dict[str, Any]:
    """
    Step 6: Decrypt either an original ciphertext (with sk_A) or a re-encrypted
    ciphertext (with sk_B):
      S = c1'^sk_B mod P = g^(r * sk_A / sk_B * sk_B) = pk_A^r mod P
      m_int = c2 * inv(S) mod P
    """
    sk = int(sk_hex, 16)
    c1 = int(cipher["c1_hex"], 16)
    c2 = int(cipher["c2_hex"], 16)

    shared = pow(c1, sk, P)
    inv_shared = pow(shared, -1, P)
    m_int = (c2 * inv_shared) % P

    sym_key = hashlib.sha256(m_int.to_bytes(192, "big")).digest()
    nonce = base64.b64decode(cipher["nonce_b64"].encode("ascii"))
    aes_ct = base64.b64decode(cipher["payload_ct_b64"].encode("ascii"))
    pt = AESGCM(sym_key).decrypt(nonce, aes_ct, b"libraedge-pre")
    return json.loads(pt.decode("utf-8"))
