"""
he.py — Paillier Homomorphic Encryption (`phe` library) for branch statistics (Step 10).

Enables the untrusted edge server to sum encrypted loan counts and encrypted loan
durations per branch WITHOUT decrypting any individual record. Only the library
holding the Paillier private key can decrypt the aggregated branch totals.
"""

from __future__ import annotations

from typing import Any, Dict, List

from phe import paillier

# Generate a 512-bit Paillier keypair at startup for responsive academic demo speed
# (Production uses >= 2048-bit modulus n).
PUBLIC_KEY, PRIVATE_KEY = paillier.generate_paillier_keypair(n_length=512)


def encrypt_loan_metrics(loan_days: int) -> Dict[str, str]:
    """
    Step 10: Kiosk encrypts (loan_flag=1, loan_days) under the library's Paillier public key.
    Serialized as ciphertext strings (big integers) for SQLite storage.
    """
    enc_flag = PUBLIC_KEY.encrypt(1)
    enc_days = PUBLIC_KEY.encrypt(int(loan_days))
    return {
        "he_flag_c_str": str(enc_flag.ciphertext(be_secure=False)),
        "he_flag_exp": str(enc_flag.exponent),
        "he_days_c_str": str(enc_days.ciphertext(be_secure=False)),
        "he_days_exp": str(enc_days.exponent),
    }


def _deserialize_enc(c_str: str, exp_str: str) -> paillier.EncryptedNumber:
    return paillier.EncryptedNumber(PUBLIC_KEY, int(c_str), int(exp_str))


def compute_branch_totals_homomorphic(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Step 10: Edge server adds Paillier ciphertexts per branch (homomorphic addition),
    then only the library private key decrypts the final branch-wide totals.
    """
    by_branch_flag: Dict[str, paillier.EncryptedNumber] = {}
    by_branch_days: Dict[str, paillier.EncryptedNumber] = {}
    sample_cipher_by_branch: Dict[str, str] = {}

    for rec in records:
        branch = rec["branch"]
        enc_flag = _deserialize_enc(rec["he_flag_c_str"], rec["he_flag_exp"])
        enc_days = _deserialize_enc(rec["he_days_c_str"], rec["he_days_exp"])

        if branch not in by_branch_flag:
            by_branch_flag[branch] = enc_flag
            by_branch_days[branch] = enc_days
        else:
            by_branch_flag[branch] = by_branch_flag[branch] + enc_flag
            by_branch_days[branch] = by_branch_days[branch] + enc_days

        sample_cipher_by_branch[branch] = str(by_branch_days[branch].ciphertext(be_secure=False))[:28] + "..."

    results = []
    grand_total_loans = 0
    grand_total_days = 0

    for branch in sorted(by_branch_flag.keys()):
        total_loans = int(PRIVATE_KEY.decrypt(by_branch_flag[branch]))
        total_days = int(PRIVATE_KEY.decrypt(by_branch_days[branch]))
        avg_days = round(total_days / total_loans, 2) if total_loans else 0.0
        grand_total_loans += total_loans
        grand_total_days += total_days
        results.append(
            {
                "branch": branch,
                "total_loans": total_loans,
                "total_loan_days": total_days,
                "avg_loan_days": avg_days,
                "homomorphic_sum_ciphertext_preview": sample_cipher_by_branch[branch],
            }
        )

    return {
        "scheme": "Paillier Partially Homomorphic Encryption (phe, additive)",
        "public_key_n_bits": PUBLIC_KEY.n.bit_length(),
        "branches": results,
        "grand_total_loans": grand_total_loans,
        "grand_total_days": grand_total_days,
    }
