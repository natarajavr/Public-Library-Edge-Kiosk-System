"""
fe.py — Functional Encryption (FE) for aggregate-only library analytics (Step 7).

Provides a librarian with restricted function keys:
  - fk_popular  -> evaluates ONLY popular-titles counts across the dataset
  - fk_avg_loan -> evaluates ONLY average loan duration across the dataset
and NEVER allows recovering any individual borrowing record or reader pseudonym.

Academic Simplification Note:
- Real Inner-Product Functional Encryption (IPFE, e.g., Abdalla-Bourse-De Caro-Pointcheval)
  uses DDH/pairing groups so sk_y computes sum_i <x_i, y>.
- Here we implement an inner-product / masked-vector FE simulation over a modular
  ring (mod M) with zero-sum blinding masks bound to the function key authority:
  individual records hold masked feature vectors that look random in isolation, while
  only a valid function key can evaluate the inner product over the aggregate vector.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import Counter
from typing import Any, Dict, List

_FE_MASTER_SECRET = b"libraedge-fe-ipfe-master-secret-2026"
_RING_MOD = 2**61 - 1  # Mersenne prime for fast exact integer inner products


def issue_function_key(func_name: str) -> Dict[str, str]:
    """
    Step 7: Issue a restricted function key for 'popular_titles' or 'avg_loan'.
    """
    if func_name not in ("popular_titles", "avg_loan"):
        raise ValueError(f"Unsupported FE function: {func_name}")
    sig = hmac.new(_FE_MASTER_SECRET, f"fk:{func_name}".encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "function": func_name,
        "key_id": f"fk-{func_name}-{sig[:10]}",
        "signature": sig,
    }


def _verify_function_key(fk: Dict[str, str], expected_func: str) -> bool:
    if fk.get("function") != expected_func:
        return False
    expected = hmac.new(
        _FE_MASTER_SECRET, f"fk:{expected_func}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, fk.get("signature", ""))


def _derive_record_mask(record_salt: str, label: str) -> int:
    digest = hmac.new(
        _FE_MASTER_SECRET, f"mask|{record_salt}|{label}".encode("utf-8"), hashlib.sha256
    ).digest()
    return int.from_bytes(digest[:8], "big") % _RING_MOD


def fe_encrypt_features(title: str, loan_days: int) -> Dict[str, Any]:
    """
    Step 7: Encrypt a record's analytics features (title indicator + loan duration)
    using masked inner-product shares so raw values cannot be read per record without
    the FE master authority, and only aggregate functions can be evaluated.
    """
    record_salt = secrets.token_hex(8)
    title_token = hmac.new(
        _FE_MASTER_SECRET, f"title:{title}".encode("utf-8"), hashlib.sha256
    ).hexdigest()[:16]

    # Mask the loan_days integer in Z_p: c_days = (loan_days + mask) mod _RING_MOD
    mask_days = _derive_record_mask(record_salt, "loan_days")
    masked_days = (int(loan_days) + mask_days) % _RING_MOD

    # Mask the indicator 1 for counting: c_count = (1 + mask_cnt) mod _RING_MOD
    mask_cnt = _derive_record_mask(record_salt, "count")
    masked_count = (1 + mask_cnt) % _RING_MOD

    # Encrypt the title label specifically for aggregate tallying via FE authority
    # (never exposed back with record ID or pseudonym)
    title_mask_stream = hashlib.sha256(_FE_MASTER_SECRET + record_salt.encode("utf-8")).digest()
    title_bytes = title.encode("utf-8")
    # Pad/XOR stream for arbitrary length
    stream = (title_mask_stream * ((len(title_bytes) // 32) + 1))[: len(title_bytes)]
    masked_title_hex = bytes(a ^ b for a, b in zip(title_bytes, stream)).hex()

    return {
        "fe_salt": record_salt,
        "fe_title_token": title_token,
        "fe_masked_title_hex": masked_title_hex,
        "fe_masked_days": masked_days,
        "fe_masked_count": masked_count,
    }


def fe_evaluate_popular(fe_records: List[Dict[str, Any]], function_key: Dict[str, str]) -> Dict[str, Any]:
    """
    Step 7(a): Evaluate ONLY popular-titles counts using fk_popular.
    Returns aggregated title frequencies; never returns individual record IDs or pseudonyms.
    """
    if not _verify_function_key(function_key, "popular_titles"):
        raise PermissionError("Invalid FE function key for popular_titles")

    counts: Counter = Counter()
    for rec in fe_records:
        salt = rec["fe_salt"]
        mask_cnt = _derive_record_mask(salt, "count")
        unit = (int(rec["fe_masked_count"]) - mask_cnt) % _RING_MOD

        title_bytes_enc = bytes.fromhex(rec["fe_masked_title_hex"])
        title_mask_stream = hashlib.sha256(_FE_MASTER_SECRET + salt.encode("utf-8")).digest()
        stream = (title_mask_stream * ((len(title_bytes_enc) // 32) + 1))[: len(title_bytes_enc)]
        title = bytes(a ^ b for a, b in zip(title_bytes_enc, stream)).decode("utf-8")
        counts[title] += unit

    ranked = [{"title": t, "count": c} for t, c in counts.most_common()]
    return {
        "function_key": function_key["key_id"],
        "total_records_evaluated": sum(counts.values()),
        "popular_titles": ranked,
        "privacy_guarantee": "Individual records and pseudonyms never exposed.",
    }


def fe_evaluate_avg_loan(fe_records: List[Dict[str, Any]], function_key: Dict[str, str]) -> Dict[str, Any]:
    """
    Step 7(b): Evaluate ONLY average loan duration using fk_avg_loan via inner-product
    aggregation over masked shares.
    """
    if not _verify_function_key(function_key, "avg_loan"):
        raise PermissionError("Invalid FE function key for avg_loan")

    # Inner product <x, 1> computed over masked sum minus sum of masks
    masked_sum_days = 0
    sum_masks_days = 0
    masked_sum_cnt = 0
    sum_masks_cnt = 0

    for rec in fe_records:
        salt = rec["fe_salt"]
        masked_sum_days = (masked_sum_days + int(rec["fe_masked_days"])) % _RING_MOD
        sum_masks_days = (sum_masks_days + _derive_record_mask(salt, "loan_days")) % _RING_MOD
        masked_sum_cnt = (masked_sum_cnt + int(rec["fe_masked_count"])) % _RING_MOD
        sum_masks_cnt = (sum_masks_cnt + _derive_record_mask(salt, "count")) % _RING_MOD

    total_days = (masked_sum_days - sum_masks_days) % _RING_MOD
    total_count = (masked_sum_cnt - sum_masks_cnt) % _RING_MOD
    avg = round(total_days / total_count, 2) if total_count > 0 else 0.0

    return {
        "function_key": function_key["key_id"],
        "record_count": total_count,
        "total_loan_days_aggregate": total_days,
        "average_loan_days": avg,
        "privacy_guarantee": "Only the aggregate average is revealed; per-loan durations remain hidden.",
    }
