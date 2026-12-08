"""
honey.py — Honey Encryption (HE / DTE) for kiosk PIN protection (Step 8).

In standard encryption, a wrong password/PIN causes decryption or padding checks
to fail, letting an offline attacker detect when they hit the right PIN.
With Honey Encryption (Juels & Ristenpart), a Distribution-Transforming Encoder
(DTE) maps every possible seed value to a valid, plausible decoy PIN & kiosk
session message. Wrong PIN guesses ALWAYS decrypt cleanly to believable decoys,
defeating brute-force verification.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Dict, List

# Plausible kiosk profile templates for the DTE message space
_PLAUSIBLE_PROFILES = [
    "Standard Patron Terminal (Shelf Access: General Fiction)",
    "Express Self-Checkout Mode (Max 5 Books / 14 Days)",
    "Branch Reference Desk Backup Session (Read-Only Catalog)",
    "Youth & Children Wing Kiosk (Standard Borrowing Enabled)",
    "Weekend Return & Renewal Terminal (Auto-Receipt Active)",
    "Inter-Library Pickup Locker Terminal (Hold Bay B)",
]

_DEFAULT_REAL_PIN = "4829"
_HONEY_SALT = b"libraedge-honey-dte-salt-2026"


def _dte_encode(pin_str: str, profile_idx: int) -> int:
    """
    Encode (4-digit PIN, profile_idx) uniformly into a 24-bit integer seed space.
    Space size: 10,000 * 6 = 60,000 (< 2^16, embedded cleanly in 32-bit uniform seed
    via modulo reduction so any 32-bit decrypted output decodes to a valid PIN + profile).
    """
    pin_val = int(pin_str) % 10000
    profile_val = profile_idx % len(_PLAUSIBLE_PROFILES)
    combined = pin_val * len(_PLAUSIBLE_PROFILES) + profile_val  # in [0, 59999]
    # Add random multiple of 60,000 up to 2^31 for uniform DTE ciphertext distribution
    max_mult = (2**31 - 1 - combined) // 60000
    k = secrets.randbelow(max_mult + 1)
    return combined + k * 60000


def _dte_decode(seed_int: int) -> Dict[str, str]:
    """
    Decode ANY 32-bit integer into a plausible 4-digit PIN and plausible kiosk message.
    Never fails! Every wrong guess yields a valid-looking decoy.
    """
    reduced = seed_int % (10000 * len(_PLAUSIBLE_PROFILES))
    pin_val = reduced // len(_PLAUSIBLE_PROFILES)
    profile_val = reduced % len(_PLAUSIBLE_PROFILES)
    return {
        "decoded_pin": f"{pin_val:04d}",
        "decoded_message": _PLAUSIBLE_PROFILES[profile_val],
    }


def _prf_mask(guess_pin: str, vault_salt_hex: str) -> int:
    digest = hmac.new(
        _HONEY_SALT + bytes.fromhex(vault_salt_hex),
        guess_pin.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return int.from_bytes(digest[:4], "big") & 0x7FFFFFFF


def create_honey_vault(real_pin: str = _DEFAULT_REAL_PIN) -> Dict[str, Any]:
    """
    Step 8: Encrypt the real kiosk PIN & profile (index 1) into a Honey Vault.
    """
    clean_pin = "".join(ch for ch in real_pin if ch.isdigit()).zfill(4)[:4]
    vault_salt_hex = secrets.token_hex(8)
    seed = _dte_encode(clean_pin, profile_idx=1)
    mask = _prf_mask(clean_pin, vault_salt_hex)
    ciphertext_int = seed ^ mask
    return {
        "vault_salt_hex": vault_salt_hex,
        "ciphertext_hex": f"{ciphertext_int:08x}",
        "real_pin_hint_for_demo": clean_pin,
    }


def honey_try_pin(vault: Dict[str, Any], guess_pin: str) -> Dict[str, Any]:
    """
    Step 8: Attempt to decrypt the Honey Vault with a guessed PIN.
    - If guess_pin == real_pin: recovers exact real PIN and true session profile.
    - If guess_pin != real_pin: XOR produces a pseudo-random seed which DTE_decode
      maps to a plausible fake PIN and believable kiosk message (no error!).
    """
    clean_guess = "".join(ch for ch in (guess_pin or "0000") if ch.isdigit()).zfill(4)[:4]
    ciphertext_int = int(vault["ciphertext_hex"], 16)
    mask = _prf_mask(clean_guess, vault["vault_salt_hex"])
    recovered_seed = ciphertext_int ^ mask
    decoded = _dte_decode(recovered_seed)

    is_actual_match = clean_guess == vault.get("real_pin_hint_for_demo")

    return {
        "guessed_pin": clean_guess,
        "decrypted_pin": decoded["decoded_pin"],
        "decrypted_message": decoded["decoded_message"],
        "ciphertext_hex": vault["ciphertext_hex"],
        "decryption_succeeded_structurally": True,  # Always True in Honey Encryption!
        "is_real_pin_match": is_actual_match,
        "note": (
            "Exact match recovered real kiosk configuration."
            if is_actual_match
            else "Wrong PIN produced a believable decoy — attacker cannot tell it failed!"
        ),
    }


def demo_three_wrong_pins(vault: Dict[str, Any], wrong_pins: List[str] | None = None) -> List[Dict[str, Any]]:
    """Run 3 wrong PIN guesses to demonstrate plausible Honey Encryption decoys."""
    real_pin = vault.get("real_pin_hint_for_demo", _DEFAULT_REAL_PIN)
    candidates = wrong_pins or ["1234", "0000", "9876"]
    results = []
    for p in candidates:
        if p == real_pin:
            p = "5555"
        results.append(honey_try_pin(vault, p))
    return results
