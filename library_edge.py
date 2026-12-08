"""
library_edge.py — LibraEdge Public-Library Edge Kiosk Server (Steps 1–14).

Flask edge server providing:
- Step 3: HMAC-SHA256 verification before storage + ciphertext-only SQLite persistence
- Step 4: Temporary-identity IBE decryption preview for authorized reader receipt
- Step 5: ABE policy ("Librarian AND Branch") enforcement endpoint
- Step 6: ElGamal-style Proxy Re-Encryption (PRE) re-keying & inter-library sharing
- Step 7: Functional Encryption (FE) aggregate-only popularity & avg loan duration
- Step 8: Honey Encryption kiosk PIN vault demo
- Step 9: Searchable Symmetric Encryption (SSE) trapdoor matching
- Step 10: Paillier Homomorphic Encryption (`phe`) branch-wide totals
- Step 11: Session login, City-Service JWT (PyJWT HS256), and QR Ticket Handover
- Step 12: Privacy-by-design data minimisation & live Privacy Audit
- Step 13: Real-time z-score / threshold anomaly detection & kiosk quarantine
- Step 14: End-to-end automated Demo Runner

Run locally:
    pip install -r requirements.txt
    python library_edge.py
Then open http://localhost:5000
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from flask import Flask, jsonify, render_template, request, session

from anomaly import AnomalyDetector
from crypto_modules import abe, aes_hmac, auth, fe, he, honey, ibe, pre, sse
from kiosk import BOOK_CATALOG, KIOSK_FLEET, KioskClient, simulate_kiosks
from privacy import minimize_metadata, run_privacy_audit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "libraedge.db")

app = Flask(__name__)
app.secret_key = os.environ.get("LIBRAEDGE_FLASK_SECRET", "libraedge-session-secret-2026")

# Core state managers
anomaly_detector = AnomalyDetector()

# Step 6: PRE keypairs for Home Library (A) and Inter-Library Staff (B)
HOME_LIBRARY_KEYS = pre.keygen("Home Library (Library A)")
PARTNER_LIBRARY_KEYS = pre.keygen("Inter-Library Partner (Library B)")
ACTIVE_REKEY: Dict[str, Optional[str]] = {"rk_hex": None, "issued_at": None}

# Step 8: Honey Encryption vault for kiosk PIN "4829"
HONEY_VAULT = honey.create_honey_vault(real_pin="4829")

# Step 7: Authorized FE function keys
FK_POPULAR = fe.issue_function_key("popular_titles")
FK_AVG_LOAN = fe.issue_function_key("avg_loan")


def log_step(step_num: int, message: str) -> None:
    """Print clear step-by-step server logs for academic demonstration."""
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [STEP {step_num}] {message}", flush=True)


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create SQLite schema storing ONLY ciphertext + minimized metadata (Step 3 & 12)."""
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS encrypted_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kiosk_id TEXT NOT NULL,
                branch TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                pseudonym TEXT NOT NULL,
                ibe_identity TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                hmac_hex TEXT NOT NULL,
                ibe_bundle_json TEXT NOT NULL,
                abe_bundle_json TEXT NOT NULL,
                pre_bundle_json TEXT,
                fe_bundle_json TEXT NOT NULL,
                sse_tokens_json TEXT NOT NULL,
                he_flag_c_str TEXT NOT NULL,
                he_flag_exp TEXT NOT NULL,
                he_days_c_str TEXT NOT NULL,
                he_days_exp TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return dict(row)


def fetch_all_records() -> List[Dict[str, Any]]:
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM encrypted_records ORDER BY id DESC"
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def process_kiosk_submission(packet: Dict[str, Any]) -> Dict[str, Any]:
    """
    Core edge ingestion pipeline (Steps 2, 3, 12, 13):
    1. Check kiosk quarantine status.
    2. Minimize metadata (drop PII / GPS, keep branch + timestamp + pseudonym).
    3. Verify HMAC-SHA256 tag over ciphertext BEFORE storing.
    4. Run anomaly detection (burst z-score, HMAC fail count, odd hours).
    5. Store ciphertext-only record in SQLite.
    """
    kiosk_id = packet.get("kiosk_id", "kiosk-central-01")
    meta = minimize_metadata(packet)
    branch = meta["branch"]

    # Step 13: Block quarantined kiosks immediately
    quarantined, q_reason = anomaly_detector.is_quarantined(kiosk_id)
    if quarantined:
        log_step(13, f"BLOCKED submission from quarantined kiosk '{kiosk_id}': {q_reason}")
        return {
            "accepted": False,
            "status_code": 403,
            "kiosk_id": kiosk_id,
            "quarantined": True,
            "error": f"Kiosk '{kiosk_id}' is QUARANTINED: {q_reason}",
        }

    # Step 3: Verify HMAC-SHA256 first
    hmac_valid = aes_hmac.verify_hmac(
        packet.get("nonce_b64", ""),
        packet.get("ciphertext_b64", ""),
        packet.get("hmac_hex", ""),
    )

    anomaly_res = anomaly_detector.record_submission(
        kiosk_id=kiosk_id,
        branch=branch,
        hmac_valid=hmac_valid,
        timestamp_iso=meta["timestamp"],
        count_for_burst=bool(packet.get("count_for_burst", True)),
        simulated_hour=packet.get("simulated_hour"),
    )

    if not hmac_valid:
        log_step(3, f"REJECTED tampered packet from '{kiosk_id}' (invalid HMAC-SHA256).")
        return {
            "accepted": False,
            "status_code": 403 if anomaly_res["quarantined"] else 400,
            "kiosk_id": kiosk_id,
            "hmac_valid": False,
            "quarantined": anomaly_res["quarantined"],
            "anomaly": anomaly_res,
            "error": "HMAC-SHA256 verification failed — tampered ciphertext rejected before storage.",
        }

    if anomaly_res["quarantined"]:
        log_step(13, f"QUARANTINED '{kiosk_id}': {anomaly_res['reason']}")
        return {
            "accepted": False,
            "status_code": 403,
            "kiosk_id": kiosk_id,
            "hmac_valid": True,
            "quarantined": True,
            "anomaly": anomaly_res,
            "error": f"Anomaly detected — kiosk '{kiosk_id}' quarantined: {anomaly_res['reason']}",
        }

    # Ensure PRE bundle exists (if submitted via custom client without library PK)
    pre_bundle = packet.get("pre_bundle")
    if pre_bundle is None:
        pre_bundle = pre.encrypt(
            HOME_LIBRARY_KEYS["pk_hex"],
            {
                "pseudonym": meta["pseudonym"],
                "branch": branch,
                "note": "Encrypted at edge ingestion under Home Library pk_A",
            },
        )

    he_bundle = packet["he_bundle"]

    with get_db_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO encrypted_records (
                kiosk_id, branch, timestamp, pseudonym, ibe_identity,
                nonce_b64, ciphertext_b64, hmac_hex,
                ibe_bundle_json, abe_bundle_json, pre_bundle_json,
                fe_bundle_json, sse_tokens_json,
                he_flag_c_str, he_flag_exp, he_days_c_str, he_days_exp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                kiosk_id,
                branch,
                meta["timestamp"],
                meta["pseudonym"],
                packet.get("ibe_identity", ""),
                packet["nonce_b64"],
                packet["ciphertext_b64"],
                packet["hmac_hex"],
                json.dumps(packet["ibe_bundle"]),
                json.dumps(packet["abe_bundle"]),
                json.dumps(pre_bundle),
                json.dumps(packet["fe_bundle"]),
                json.dumps(packet["sse_tokens"]),
                he_bundle["he_flag_c_str"],
                he_bundle["he_flag_exp"],
                he_bundle["he_days_c_str"],
                he_bundle["he_days_exp"],
            ),
        )
        conn.commit()
        record_id = cur.lastrowid

    return {
        "accepted": True,
        "status_code": 201,
        "record_id": record_id,
        "kiosk_id": kiosk_id,
        "branch": branch,
        "pseudonym": meta["pseudonym"],
        "ibe_identity": packet.get("ibe_identity", ""),
        "hmac_valid": True,
        "dropped_sensitive_fields": meta["dropped_sensitive_fields"],
        "z_score": anomaly_res["z_score"],
    }


def seed_initial_data_if_empty() -> None:
    """Seed ~50 realistic encrypted borrowing events on first run."""
    with get_db_connection() as conn:
        count = conn.execute("SELECT COUNT(*) FROM encrypted_records").fetchone()[0]
    if count == 0:
        log_step(1, "Database empty — running simulate_kiosks(50) across 3 branches & 4 kiosks...")
        results = simulate_kiosks(
            count=50,
            library_pk_hex=HOME_LIBRARY_KEYS["pk_hex"],
            submit_fn=process_kiosk_submission,
        )
        ok_count = sum(1 for r in results if r.get("accepted"))
        log_step(3, f"Seeded {ok_count} HMAC-verified ciphertext records into SQLite ({DB_PATH}).")
    else:
        log_step(1, f"Loaded existing SQLite database with {count} encrypted records.")


# ---------------------------------------------------------------------------
# Frontend Route
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# REST API Endpoints
# ---------------------------------------------------------------------------
@app.route("/api/kiosk/submit", methods=["POST"])
def api_kiosk_submit():
    """
    Step 1, 2, 3, 12, 13:
    Accept either a raw pre-encrypted kiosk packet OR a simulator form payload
    {title, subject, loan_days, branch, kiosk_id, reader_card_secret, simulate_tamper, simulated_hour}.
    """
    data = request.get_json(silent=True) or {}

    if "ciphertext_b64" in data and "hmac_hex" in data:
        packet = data
    else:
        kiosk_id = data.get("kiosk_id", "kiosk-central-01")
        branch = data.get("branch", "Central")
        title = (data.get("title") or "Wings of Fire").strip()
        subject = (data.get("subject") or "General Literature").strip()
        loan_days = int(data.get("loan_days") or 14)
        simulate_tamper = bool(data.get("simulate_tamper", False))
        simulated_hour = data.get("simulated_hour")

        client = KioskClient(
            kiosk_id=kiosk_id,
            branch=branch,
            library_pk_hex=HOME_LIBRARY_KEYS["pk_hex"],
        )
        packet = client.create_borrowing_event(
            title=title,
            subject=subject,
            loan_days=loan_days,
            reader_card_secret=data.get("reader_card_secret"),
            simulate_tamper=simulate_tamper,
            simulated_hour=int(simulated_hour) if simulated_hour not in (None, "") else None,
        )
        # Preserve any forbidden fields passed from UI just to prove Step 12 strips them
        for field in ("reader_name", "card_number", "gps_lat", "gps_lon"):
            if field in data:
                packet[field] = data[field]

        log_step(2, f"Kiosk '{kiosk_id}' encrypted '{title}' with AES-256-GCM + HMAC-SHA256 (tamper={simulate_tamper}).")

    res = process_kiosk_submission(packet)
    status_code = res.pop("status_code", 200)
    if res.get("accepted"):
        log_step(3, f"Edge verified HMAC & stored ciphertext record #{res['record_id']} (pseudonym={res['pseudonym']}).")
        res["crypto_preview"] = {
            "pseudonym": packet["pseudonym"],
            "ibe_identity": packet["ibe_identity"],
            "nonce_b64": packet["nonce_b64"],
            "ciphertext_b64": packet["ciphertext_b64"],
            "hmac_hex": packet["hmac_hex"],
            "sse_token_count": len(packet["sse_tokens"]),
            "sse_tokens_sample": packet["sse_tokens"][:3],
            "abe_policy": packet["abe_bundle"]["policy"],
            "he_days_cipher_preview": packet["he_bundle"]["he_days_c_str"][:26] + "...",
        }
    return jsonify(res), status_code


@app.route("/api/records", methods=["GET"])
def api_records():
    """Return ciphertext-only metadata records stored at the edge."""
    limit = int(request.args.get("limit", 50))
    rows = fetch_all_records()
    formatted = []
    for r in rows[:limit]:
        abe_b = json.loads(r["abe_bundle_json"])
        sse_toks = json.loads(r["sse_tokens_json"])
        pre_b = json.loads(r["pre_bundle_json"]) if r["pre_bundle_json"] else {}
        formatted.append(
            {
                "id": r["id"],
                "kiosk_id": r["kiosk_id"],
                "branch": r["branch"],
                "timestamp": r["timestamp"],
                "pseudonym": r["pseudonym"],
                "ibe_identity": r["ibe_identity"],
                "nonce_b64": r["nonce_b64"],
                "ciphertext_preview": r["ciphertext_b64"][:36] + "...",
                "ciphertext_b64": r["ciphertext_b64"],
                "hmac_preview": r["hmac_hex"][:24] + "...",
                "hmac_hex": r["hmac_hex"],
                "abe_policy": abe_b.get("policy"),
                "sse_token_count": len(sse_toks),
                "pre_c1_preview": (pre_b.get("c1_hex", "")[:22] + "...") if pre_b else "",
            }
        )
    return jsonify({"total_records": len(rows), "records": formatted})


@app.route("/api/search", methods=["POST"])
def api_search():
    """
    Step 9: SSE Trapdoor Search.
    Accepts either {'trapdoor': '<32-char hex>'} directly or {'keyword': '...'}
    (where the client terminal derives the trapdoor first and submits only the
    trapdoor to the edge matcher).
    """
    data = request.get_json(silent=True) or {}
    keyword = (data.get("keyword") or "").strip()
    trapdoor = (data.get("trapdoor") or "").strip()

    if not trapdoor and keyword:
        trapdoor = sse.generate_trapdoor(keyword)

    if not trapdoor:
        return jsonify({"error": "Provide a search keyword or SSE trapdoor token."}), 400

    rows = fetch_all_records()
    matches = []
    for r in rows:
        tokens = json.loads(r["sse_tokens_json"])
        if sse.edge_match_trapdoor(tokens, trapdoor):
            matches.append(
                {
                    "id": r["id"],
                    "kiosk_id": r["kiosk_id"],
                    "branch": r["branch"],
                    "timestamp": r["timestamp"],
                    "pseudonym": r["pseudonym"],
                    "ciphertext_preview": r["ciphertext_b64"][:34] + "...",
                    "hmac_preview": r["hmac_hex"][:20] + "...",
                }
            )

    log_step(9, f"SSE edge matched trapdoor '{trapdoor[:14]}...' -> {len(matches)} encrypted record(s) (keyword hidden from edge).")
    return jsonify(
        {
            "trapdoor": trapdoor,
            "match_count": len(matches),
            "matches": matches,
            "edge_knowledge": "Edge compared opaque HMAC tokens only; plaintext search term never stored or logged.",
        }
    )


@app.route("/api/fe/popular", methods=["GET"])
def api_fe_popular():
    """Step 7(a): Evaluate Functional Encryption popular-titles count."""
    rows = fetch_all_records()
    fe_list = [json.loads(r["fe_bundle_json"]) for r in rows]
    res = fe.fe_evaluate_popular(fe_list, FK_POPULAR)
    log_step(7, f"FE fk_popular evaluated across {res['total_records_evaluated']} records.")
    return jsonify(res)


@app.route("/api/fe/avg_loan", methods=["GET"])
def api_fe_avg_loan():
    """Step 7(b): Evaluate Functional Encryption average loan duration."""
    rows = fetch_all_records()
    fe_list = [json.loads(r["fe_bundle_json"]) for r in rows]
    res = fe.fe_evaluate_avg_loan(fe_list, FK_AVG_LOAN)
    log_step(7, f"FE fk_avg_loan evaluated -> avg {res['average_loan_days']} days.")
    return jsonify(res)


@app.route("/api/he/branch_stats", methods=["GET"])
def api_he_branch_stats():
    """Step 10: Paillier Homomorphic Encryption branch-wide totals."""
    rows = fetch_all_records()
    res = he.compute_branch_totals_homomorphic(rows)
    log_step(10, f"HE Paillier homomorphic sums decrypted -> {res['grand_total_loans']} loans, {res['grand_total_days']} total days.")
    return jsonify(res)


@app.route("/api/abe/decrypt", methods=["POST"])
def api_abe_decrypt():
    """
    Step 5: Attribute-Based Encryption ("Librarian AND Branch") decryption test.
    """
    data = request.get_json(silent=True) or {}
    record_id = data.get("record_id")
    role = (data.get("role") or "Patron").strip()
    user_branch = (data.get("branch") or "Central").strip()

    rows = fetch_all_records()
    if not rows:
        return jsonify({"error": "No records available."}), 404

    target = None
    if record_id is not None:
        for r in rows:
            if r["id"] == int(record_id):
                target = r
                break
    else:
        target = rows[0]

    if not target:
        return jsonify({"error": f"Record #{record_id} not found."}), 404

    abe_bundle = json.loads(target["abe_bundle_json"])
    user_key = abe.issue_user_key(role=role, branch=user_branch)
    result = abe.decrypt_with_abe(abe_bundle, user_key)
    result["record_id"] = target["id"]
    result["record_branch"] = target["branch"]

    log_step(5, f"ABE check record #{target['id']} ({target['branch']}) for role={role}, branch={user_branch} -> {'ALLOWED' if result['allowed'] else 'DENIED'}")
    return jsonify(result)


@app.route("/api/ibe/demo", methods=["POST"])
def api_ibe_demo():
    """Step 4: Demonstrate PKG temporary-identity key extraction & decryption."""
    data = request.get_json(silent=True) or {}
    record_id = data.get("record_id")
    rows = fetch_all_records()
    if not rows:
        return jsonify({"error": "No records available."}), 404

    target = next((r for r in rows if record_id is None or r["id"] == int(record_id)), rows[0])
    ibe_bundle = json.loads(target["ibe_bundle_json"])
    identity = ibe_bundle["ibe_identity"]
    extracted_key = ibe.extract_identity_key(identity)
    decrypted = ibe.ibe_decrypt(
        identity,
        ibe_bundle["ibe_nonce_b64"],
        ibe_bundle["ibe_ciphertext_b64"],
        identity_key=extracted_key,
    )
    log_step(4, f"IBE PKG extracted key for '{identity}' and decrypted reader receipt.")
    return jsonify(
        {
            "record_id": target["id"],
            "ibe_identity": identity,
            "extracted_key_preview": extracted_key.hex()[:32] + "...",
            "scheme": ibe_bundle.get("scheme"),
            "decrypted_receipt": decrypted,
        }
    )


@app.route("/api/pre/rekey", methods=["POST"])
def api_pre_rekey():
    """Step 6: Home Library A issues re-encryption key rk(A -> B) for Inter-Library B."""
    rk_obj = pre.rekey(HOME_LIBRARY_KEYS["sk_hex"], PARTNER_LIBRARY_KEYS["sk_hex"])
    ACTIVE_REKEY["rk_hex"] = rk_obj["rk_hex"]
    ACTIVE_REKEY["issued_at"] = datetime.now(timezone.utc).isoformat()
    log_step(6, f"Library A issued PRE re-encryption key rk(A -> B): {rk_obj['rk_hex'][:24]}...")
    return jsonify(
        {
            "library_a_pk_preview": HOME_LIBRARY_KEYS["pk_hex"][:28] + "...",
            "library_b_pk_preview": PARTNER_LIBRARY_KEYS["pk_hex"][:28] + "...",
            "rk_preview": rk_obj["rk_hex"][:32] + "...",
            "scheme": rk_obj["scheme"],
            "issued_at": ACTIVE_REKEY["issued_at"],
        }
    )


@app.route("/api/pre/share", methods=["POST"])
def api_pre_share():
    """
    Step 6: Untrusted edge proxy re-encrypts a record from Library A to Library B
    without seeing plaintext; Partner Library B then decrypts with sk_B.
    """
    data = request.get_json(silent=True) or {}
    record_id = data.get("record_id")

    if not ACTIVE_REKEY["rk_hex"]:
        rk_obj = pre.rekey(HOME_LIBRARY_KEYS["sk_hex"], PARTNER_LIBRARY_KEYS["sk_hex"])
        ACTIVE_REKEY["rk_hex"] = rk_obj["rk_hex"]
        ACTIVE_REKEY["issued_at"] = datetime.now(timezone.utc).isoformat()

    rows = fetch_all_records()
    if not rows:
        return jsonify({"error": "No records available."}), 404

    target = next((r for r in rows if record_id is None or r["id"] == int(record_id)), rows[0])
    orig_cipher = json.loads(target["pre_bundle_json"])

    # Edge proxy performs re-encryption blindly
    re_cipher = pre.re_encrypt(ACTIVE_REKEY["rk_hex"], orig_cipher)

    # Inter-Library Staff B decrypts with sk_B
    decrypted_by_b = pre.decrypt(PARTNER_LIBRARY_KEYS["sk_hex"], re_cipher)

    log_step(6, f"PRE edge re-encrypted record #{target['id']} (blindly) -> Inter-Library B decrypted successfully.")
    return jsonify(
        {
            "record_id": target["id"],
            "branch": target["branch"],
            "edge_saw_plaintext": False,
            "original_c1_preview": orig_cipher["c1_hex"][:28] + "...",
            "reencrypted_c1_preview": re_cipher["c1_hex"][:28] + "...",
            "rk_preview": ACTIVE_REKEY["rk_hex"][:24] + "...",
            "decrypted_by_interlibrary_b": decrypted_by_b,
        }
    )


@app.route("/api/honey/try_pin", methods=["POST"])
def api_honey_try_pin():
    """
    Step 8: Honey Encryption PIN check.
    Wrong PINs always decrypt cleanly to plausible decoy PINs & messages!
    Also feeds excessive failures to AnomalyDetector (Step 13).
    """
    data = request.get_json(silent=True) or {}
    pin = str(data.get("pin") or "0000")
    kiosk_id = data.get("kiosk_id", "kiosk-central-01")
    run_demo_3 = bool(data.get("demo_three_wrong", False))

    if run_demo_3:
        decoys = honey.demo_three_wrong_pins(HONEY_VAULT, ["1234", "0000", "9876"])
        log_step(8, "Honey Encryption demo: 3 wrong PIN guesses produced 3 plausible decoys.")
        return jsonify(
            {
                "vault_ciphertext_hex": HONEY_VAULT["ciphertext_hex"],
                "real_pin_demo_hint": HONEY_VAULT["real_pin_hint_for_demo"],
                "three_wrong_attempts": decoys,
            }
        )

    res = honey.honey_try_pin(HONEY_VAULT, pin)
    if not res["is_real_pin_match"]:
        anom = anomaly_detector.record_pin_failure(kiosk_id)
        res["anomaly_status"] = anom
    log_step(8, f"Honey PIN attempt '{pin}' -> decoded plausible '{res['decrypted_pin']}' (real_match={res['is_real_pin_match']}).")
    return jsonify(res)


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    """Step 11: Library single-domain session login."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    user = auth.authenticate_user(username, password)
    if not user:
        return jsonify({"authenticated": False, "error": "Invalid credentials."}), 401
    session["user"] = user
    log_step(11, f"Session login succeeded for {user['display_name']} ({user['role']} @ {user['branch']}).")
    return jsonify({"authenticated": True, "user": user})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    session.pop("user", None)
    return jsonify({"authenticated": False})


@app.route("/api/auth/status", methods=["GET"])
def api_auth_status():
    user = session.get("user")
    return jsonify({"authenticated": user is not None, "user": user})


@app.route("/api/auth/jwt", methods=["POST"])
def api_auth_jwt():
    """Step 11: Issue & decode City-Service JWT (PyJWT, HS256, expiry)."""
    data = request.get_json(silent=True) or {}
    user = session.get("user")
    if not user:
        # Allow issuing for selected demo account or default central librarian
        uname = data.get("username", "librarian.central")
        pw = data.get("password", "libra123")
        user = auth.authenticate_user(uname, pw) or {
            "username": "librarian.central",
            "role": "Librarian",
            "branch": "Central",
            "display_name": "Anita Sharma (Central Librarian)",
        }

    jwt_bundle = auth.issue_city_jwt(user, ttl_minutes=15)
    # Also verify immediately to confirm signature & expiry validity
    verified = auth.verify_city_jwt(jwt_bundle["token"])
    log_step(11, f"Issued HS256 City-Service JWT for '{user['username']}' (jti={verified['jti']}).")
    return jsonify(jwt_bundle)


@app.route("/api/auth/ticket", methods=["POST"])
def api_auth_ticket():
    """Step 11: Generate short-lived one-time handover ticket + QR SVG."""
    user = session.get("user") or {
        "username": "librarian.central",
        "role": "Librarian",
        "branch": "Central",
        "display_name": "Anita Sharma (Central Librarian)",
    }
    ticket_bundle = auth.create_handover_ticket(user, ttl_seconds=120)
    log_step(11, f"Created one-time mobile handover ticket {ticket_bundle['ticket']} (TTL=120s).")
    return jsonify(ticket_bundle)


@app.route("/api/auth/redeem", methods=["POST"])
def api_auth_redeem():
    """Step 11: Redeem one-time handover ticket on mobile device."""
    data = request.get_json(silent=True) or {}
    ticket = data.get("ticket", "")
    res = auth.redeem_handover_ticket(ticket)
    status = 200 if res.get("ok") else 400
    if res.get("ok"):
        log_step(11, f"Mobile handover ticket '{ticket}' redeemed -> issued mobile JWT.")
    return jsonify(res), status


@app.route("/api/anomaly/status", methods=["GET"])
def api_anomaly_status():
    """Step 13: Return kiosk health tiles, z-scores, quarantine list, and alerts."""
    return jsonify(anomaly_detector.get_status())


@app.route("/api/anomaly/reset", methods=["POST"])
def api_anomaly_reset():
    """Restore quarantined kiosks for demo replay."""
    data = request.get_json(silent=True) or {}
    kiosk_id = data.get("kiosk_id")
    if kiosk_id:
        ok = anomaly_detector.release_quarantine(kiosk_id)
        return jsonify({"ok": ok, "status": anomaly_detector.get_status()})
    anomaly_detector.reset_all()
    log_step(13, "Anomaly detector reset — all kiosks restored to ACTIVE.")
    return jsonify({"ok": True, "status": anomaly_detector.get_status()})


@app.route("/api/attack/simulate", methods=["POST"])
def api_attack_simulate():
    """
    Step 13: Simulate an attack on a kiosk and observe automatic quarantine.
    Supports: 'hmac_tamper', 'burst', 'odd_hour', 'pin_bruteforce'.
    """
    data = request.get_json(silent=True) or {}
    attack_type = data.get("attack_type", "hmac_tamper")
    kiosk_id = data.get("kiosk_id", "kiosk-south-01")
    branch = next((k["branch"] for k in KIOSK_FLEET if k["kiosk_id"] == kiosk_id), "South")

    # Release first if already quarantined so the attack simulation demonstrates detection cleanly
    anomaly_detector.release_quarantine(kiosk_id)

    events_log = []
    client = KioskClient(kiosk_id=kiosk_id, branch=branch, library_pk_hex=HOME_LIBRARY_KEYS["pk_hex"])

    if attack_type == "hmac_tamper":
        for i in range(3):
            pkt = client.create_borrowing_event(
                title="Tampered Payload",
                subject="Attack",
                loan_days=14,
                simulate_tamper=True,
                count_for_burst=False,
            )
            res = process_kiosk_submission(pkt)
            events_log.append(f"Tampered packet #{i+1}: HMAC invalid -> quarantined={res.get('quarantined')}")
    elif attack_type == "burst":
        for i in range(9):
            pkt = client.create_borrowing_event(
                title="Atomic Habits",
                subject="Burst Flood",
                loan_days=7,
                count_for_burst=True,
            )
            res = process_kiosk_submission(pkt)
            if res.get("quarantined"):
                events_log.append(f"Burst packet #{i+1}: z-score threshold breached -> QUARANTINED")
                break
            events_log.append(f"Burst packet #{i+1}: z-score={res.get('z_score')}")
    elif attack_type == "odd_hour":
        for i in range(2):
            pkt = client.create_borrowing_event(
                title="Clean Code",
                subject="Night Activity",
                loan_days=14,
                simulated_hour=2,
                count_for_burst=False,
            )
            res = process_kiosk_submission(pkt)
            events_log.append(f"02:00 AM packet #{i+1}: quarantined={res.get('quarantined')}")
    else:  # pin_bruteforce
        for i in range(5):
            r = anomaly_detector.record_pin_failure(kiosk_id, branch)
            events_log.append(f"Wrong PIN guess #{i+1}: pin_failures={r['pin_failures']}, quarantined={r['quarantined']}")

    status = anomaly_detector.get_status()
    log_step(13, f"Simulated '{attack_type}' attack on '{kiosk_id}' -> kiosk quarantined={anomaly_detector.is_quarantined(kiosk_id)[0]}.")
    return jsonify(
        {
            "attack_type": attack_type,
            "target_kiosk": kiosk_id,
            "trace": events_log,
            "quarantined": anomaly_detector.is_quarantined(kiosk_id)[0],
            "anomaly_status": status,
        }
    )


@app.route("/api/privacy/audit", methods=["GET"])
def api_privacy_audit():
    """Step 12: Return live Privacy Audit proving what is and is not stored."""
    rows = fetch_all_records()
    audit = run_privacy_audit(rows)
    log_step(12, f"Privacy Audit ran across {audit['audited_records']} records -> {audit['privacy_status']}.")
    return jsonify(audit)


@app.route("/api/demo/run", methods=["POST"])
def api_demo_run():
    """
    Step 14: Execute complete end-to-end demo sequence:
      1. Kiosk encrypts & signs borrowing event ->
      2. Edge verifies HMAC & stores ciphertext ->
      3. Librarian performs SSE trapdoor search ->
      4. Librarian computes FE popularity + HE totals ->
      5. Library issues PRE re-key & shares to Inter-Library B ->
      6. Rogue kiosk attack detected & quarantined.
    """
    anomaly_detector.release_quarantine("kiosk-south-01")
    steps_output = []

    # Stage 1: Kiosk creates & encrypts event
    kiosk = KioskClient("kiosk-central-01", "Central", library_pk_hex=HOME_LIBRARY_KEYS["pk_hex"])
    pkt = kiosk.create_borrowing_event(
        title="Wings of Fire",
        subject="Biography Science Inspiration",
        loan_days=14,
        reader_card_secret="PATRON-CARD-9901",
        count_for_burst=False,
    )
    steps_output.append(
        {
            "stage": "1. Kiosk Encrypt & Sign",
            "module": "AES-256-GCM + HMAC + IBE + Privacy",
            "status": "OK",
            "detail": (
                f"Pseudonym={pkt['pseudonym']}, IBE_ID={pkt['ibe_identity']}, "
                f"Ciphertext={pkt['ciphertext_b64'][:24]}..., HMAC={pkt['hmac_hex'][:18]}..."
            ),
        }
    )

    # Stage 2: Edge verifies HMAC & stores ciphertext
    sub_res = process_kiosk_submission(pkt)
    rec_id = sub_res["record_id"]
    steps_output.append(
        {
            "stage": "2. Edge Verify & Store",
            "module": "HMAC-SHA256 + SQLite",
            "status": "OK",
            "detail": f"HMAC verified! Stored ciphertext record #{rec_id} at branch='{sub_res['branch']}' (0 plaintext titles stored).",
        }
    )

    # Stage 3: SSE Trapdoor Search
    trapdoor = sse.generate_trapdoor("Wings")
    rows = fetch_all_records()
    sse_hits = [r["id"] for r in rows if sse.edge_match_trapdoor(json.loads(r["sse_tokens_json"]), trapdoor)]
    steps_output.append(
        {
            "stage": "3. SSE Encrypted Search",
            "module": "SSE (HMAC Trapdoor)",
            "status": "OK",
            "detail": f"Submitted trapdoor={trapdoor[:18]}... for 'Wings' -> matched {len(sse_hits)} encrypted records without exposing keyword.",
        }
    )

    # Stage 4: FE Popularity & HE Branch Totals
    fe_list = [json.loads(r["fe_bundle_json"]) for r in rows]
    pop = fe.fe_evaluate_popular(fe_list, FK_POPULAR)
    top_book = pop["popular_titles"][0] if pop["popular_titles"] else {"title": "N/A", "count": 0}
    he_stats = he.compute_branch_totals_homomorphic(rows)
    steps_output.append(
        {
            "stage": "4. FE Popularity & HE Totals",
            "module": "Functional Encryption + Paillier HE",
            "status": "OK",
            "detail": (
                f"FE Top Title='{top_book['title']}' ({top_book['count']} loans); "
                f"HE Grand Total={he_stats['grand_total_loans']} loans, {he_stats['grand_total_days']} total loan days."
            ),
        }
    )

    # Stage 5: PRE Re-key & Inter-Library Share
    rk_obj = pre.rekey(HOME_LIBRARY_KEYS["sk_hex"], PARTNER_LIBRARY_KEYS["sk_hex"])
    ACTIVE_REKEY["rk_hex"] = rk_obj["rk_hex"]
    target_row = next((r for r in rows if r["id"] == rec_id), rows[0])
    orig_pre = json.loads(target_row["pre_bundle_json"])
    re_pre = pre.re_encrypt(rk_obj["rk_hex"], orig_pre)
    b_plain = pre.decrypt(PARTNER_LIBRARY_KEYS["sk_hex"], re_pre)
    steps_output.append(
        {
            "stage": "5. PRE Inter-Library Share",
            "module": "ElGamal Proxy Re-Encryption",
            "status": "OK",
            "detail": (
                f"Issued rk(A->B)={rk_obj['rk_hex'][:16]}... Edge blindly transformed record #{rec_id}; "
                f"Partner Library B decrypted title='{b_plain.get('title')}'."
            ),
        }
    )

    # Stage 6: Anomaly Detection & Quarantine
    bad_kiosk = KioskClient("kiosk-south-01", "South", library_pk_hex=HOME_LIBRARY_KEYS["pk_hex"])
    for _ in range(3):
        bad_pkt = bad_kiosk.create_borrowing_event(
            title="Tampered Book", subject="Attack", simulate_tamper=True, count_for_burst=False
        )
        process_kiosk_submission(bad_pkt)
    is_q, q_reason = anomaly_detector.is_quarantined("kiosk-south-01")
    steps_output.append(
        {
            "stage": "6. Attack Detection & Quarantine",
            "module": "Anomaly Detector",
            "status": "ALERT" if is_q else "OK",
            "detail": f"Simulated 3 tampered HMAC submissions on kiosk-south-01 -> Quarantined={is_q} ({q_reason}).",
        }
    )

    log_step(14, "Full end-to-end 6-stage LibraEdge demo pipeline completed.")
    return jsonify({"ok": True, "steps": steps_output, "record_id": rec_id})


if __name__ == "__main__":
    print("=" * 68)
    print("  LibraEdge - Public-Library Edge Kiosk System (Module IV, Case 20)")
    print("=" * 68)
    init_db()
    seed_initial_data_if_empty()
    port = int(os.environ.get("PORT", "5000"))
    print(f"[SERVER] Starting Flask edge server on http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
