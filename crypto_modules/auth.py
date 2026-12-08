"""
auth.py — Authentication, City-Service JWT (PyJWT), and Mobile Ticket Handover (Step 11).

Implements three complementary authentication flows:
1. Library single-domain session login (username/password verified with constant-time hash).
2. City-Service JWT (PyJWT, HS256, short expiry) for cross-service municipal API calls.
3. Short-lived one-time handover ticket + QR-style SVG code for seamless continuation
   from a library workstation to a mobile device.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt

JWT_SECRET = "libraedge-city-service-jwt-hs256-secret-2026"
JWT_ALGORITHM = "HS256"

# Demo library accounts (in production: salted Argon2/bcrypt database)
_DEMO_USERS: Dict[str, Dict[str, str]] = {
    "librarian.central": {
        "password_hash": hashlib.sha256(b"libra123").hexdigest(),
        "role": "Librarian",
        "branch": "Central",
        "display_name": "Anita Sharma (Central Librarian)",
    },
    "librarian.north": {
        "password_hash": hashlib.sha256(b"north123").hexdigest(),
        "role": "Librarian",
        "branch": "North",
        "display_name": "David Chen (North Librarian)",
    },
    "interlibrary.staff": {
        "password_hash": hashlib.sha256(b"partner123").hexdigest(),
        "role": "InterLibrary",
        "branch": "South",
        "display_name": "Elena Gomez (Partner Library Staff)",
    },
    "patron.guest": {
        "password_hash": hashlib.sha256(b"guest123").hexdigest(),
        "role": "Patron",
        "branch": "Central",
        "display_name": "Guest Reader",
    },
}

# In-memory short-lived one-time handover tickets: ticket_id -> metadata
_HANDOVER_TICKETS: Dict[str, Dict[str, Any]] = {}


def authenticate_user(username: str, password: str) -> Optional[Dict[str, str]]:
    """Verify demo librarian/staff credentials."""
    user = _DEMO_USERS.get((username or "").strip().lower())
    if not user:
        return None
    pw_hash = hashlib.sha256((password or "").encode("utf-8")).hexdigest()
    if not hmac.compare_digest(pw_hash, user["password_hash"]):
        return None
    return {
        "username": username.strip().lower(),
        "role": user["role"],
        "branch": user["branch"],
        "display_name": user["display_name"],
    }


def issue_city_jwt(user_info: Dict[str, str], ttl_minutes: int = 15) -> Dict[str, Any]:
    """
    Step 11: Issue an HS256 JWT for cross-service city library portal calls.
    """
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=ttl_minutes)
    payload = {
        "sub": user_info["username"],
        "name": user_info["display_name"],
        "role": user_info["role"],
        "branch": user_info["branch"],
        "iss": "libraedge-auth-authority",
        "aud": "city-library-services",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": secrets.token_hex(8),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return {
        "token": token,
        "algorithm": JWT_ALGORITHM,
        "expires_at": exp.isoformat(),
        "decoded_claims": payload,
    }


def verify_city_jwt(token: str) -> Dict[str, Any]:
    """Verify HS256 JWT signature and expiry."""
    return jwt.decode(
        token,
        JWT_SECRET,
        algorithms=[JWT_ALGORITHM],
        audience="city-library-services",
    )


def _generate_qr_svg(data_str: str) -> str:
    """
    Generate a crisp, deterministic 17x17 QR-style SVG matrix encoding the handover
    ticket hash so it renders immediately in the UI with zero external dependencies.
    """
    digest = hashlib.sha256(data_str.encode("utf-8")).digest()
    size = 17
    cell = 8
    margin = 8
    total_px = size * cell + 2 * margin
    rects = []

    def is_finder(r: int, c: int) -> Optional[bool]:
        # 5x5 corner finder markers at top-left, top-right, bottom-left
        for fr, fc in ((0, 0), (0, size - 5), (size - 5, 0)):
            if fr <= r < fr + 5 and fc <= c < fc + 5:
                dr, dc = r - fr, c - fc
                if dr in (0, 4) or dc in (0, 4) or (dr == 2 and dc == 2):
                    return True
                return False
        return None

    bit_idx = 0
    for r in range(size):
        for c in range(size):
            finder = is_finder(r, c)
            if finder is not None:
                filled = finder
            else:
                byte = digest[(bit_idx // 8) % len(digest)]
                filled = bool((byte >> (bit_idx % 8)) & 1)
                bit_idx += 1
            if filled:
                x = margin + c * cell
                y = margin + r * cell
                rects.append(f'<rect x="{x}" y="{y}" width="{cell}" height="{cell}" rx="1.5" fill="#1e1b4b"/>')

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_px} {total_px}" '
        f'width="156" height="156" style="background:#ffffff;border-radius:12px;border:2px solid #e0e7ff">'
        + "".join(rects)
        + "</svg>"
    )


def create_handover_ticket(user_info: Dict[str, str], ttl_seconds: int = 120) -> Dict[str, Any]:
    """
    Step 11: Create a short-lived one-time ticket + QR-style code for mobile handover.
    """
    ticket_code = f"LBR-{secrets.token_hex(3).upper()}-{secrets.token_hex(3).upper()}"
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=ttl_seconds)

    _HANDOVER_TICKETS[ticket_code] = {
        "user": user_info,
        "created_at": now.isoformat(),
        "expires_at": expires_at,
        "redeemed": False,
    }

    qr_uri = f"libraedge://handover?ticket={ticket_code}&branch={user_info['branch']}"
    return {
        "ticket": ticket_code,
        "ttl_seconds": ttl_seconds,
        "expires_at": expires_at.isoformat(),
        "qr_uri": qr_uri,
        "qr_svg": _generate_qr_svg(qr_uri),
    }


def redeem_handover_ticket(ticket_code: str) -> Dict[str, Any]:
    """
    Step 11: Redeem a one-time handover ticket on a mobile device.
    Rejects expired, unknown, or already-used tickets.
    """
    code = (ticket_code or "").strip().upper()
    entry = _HANDOVER_TICKETS.get(code)
    if not entry:
        return {"ok": False, "error": "Ticket not found."}
    if entry["redeemed"]:
        return {"ok": False, "error": "Ticket already redeemed (one-time use enforced)."}
    if datetime.now(timezone.utc) > entry["expires_at"]:
        return {"ok": False, "error": "Ticket expired."}

    entry["redeemed"] = True
    user_info = entry["user"]
    jwt_bundle = issue_city_jwt(user_info, ttl_minutes=15)
    return {
        "ok": True,
        "message": f"Handover complete for {user_info['display_name']} on mobile device.",
        "user": user_info,
        "mobile_jwt": jwt_bundle,
    }
