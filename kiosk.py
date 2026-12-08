"""
kiosk.py — Public-Library Edge Kiosk client & simulator (Step 1).

Each kiosk client creates borrowing events, protects reader privacy via rotating
temporary pseudonyms & branch-only location (Step 12), encrypts payloads with:
  - AES-256-GCM + HMAC-SHA256 Encrypt-then-MAC (Step 2)
  - IBE to a temporary reader identity (Step 4)
  - ABE under policy "Librarian AND Branch" (Step 5)
  - ElGamal Proxy Re-Encryption under Library A's public key (Step 6)
  - Functional Encryption masked feature vector (Step 7)
  - Searchable Symmetric Encryption HMAC keyword tokens (Step 9)
  - Paillier Homomorphic Encryption loan metrics (Step 10)
and transmits the ciphertext-only bundle to the edge server.
"""

from __future__ import annotations

import json
import random
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from crypto_modules import abe, aes_hmac, fe, he, ibe, pre, sse
from privacy import (
    generate_rotating_pseudonym,
    generate_temp_ibe_identity,
    sanitize_branch,
)

# Seed book catalog for realistic public-library borrowing simulation
BOOK_CATALOG = [
    {"title": "Wings of Fire", "subject": "Biography Science Inspiration"},
    {"title": "The Alchemist", "subject": "Fiction Philosophy Adventure"},
    {"title": "Atomic Habits", "subject": "Self-Help Productivity Psychology"},
    {"title": "Clean Code", "subject": "Software Engineering Programming"},
    {"title": "Sapiens", "subject": "History Anthropology Science"},
    {"title": "Deep Work", "subject": "Productivity Focus Career"},
    {"title": "The Pragmatic Programmer", "subject": "Software Engineering Architecture"},
    {"title": "1984", "subject": "Classic Fiction Dystopia"},
    {"title": "A Brief History of Time", "subject": "Physics Cosmology Science"},
    {"title": "Educated", "subject": "Memoir Education Biography"},
    {"title": "To Kill a Mockingbird", "subject": "Classic Fiction Justice"},
    {"title": "Designing Data-Intensive Applications", "subject": "Distributed Systems Engineering"},
]

KIOSK_FLEET = [
    {"kiosk_id": "kiosk-central-01", "branch": "Central"},
    {"kiosk_id": "kiosk-central-02", "branch": "Central"},
    {"kiosk_id": "kiosk-north-01", "branch": "North"},
    {"kiosk_id": "kiosk-south-01", "branch": "South"},
]


class KioskClient:
    """
    Step 1: Library Kiosk client responsible for creating, encrypting, and signing
    borrowing events before sending them to the edge server.
    """

    def __init__(
        self,
        kiosk_id: str,
        branch: str,
        library_pk_hex: Optional[str] = None,
    ) -> None:
        self.kiosk_id = kiosk_id
        self.branch = sanitize_branch(branch)
        self.library_pk_hex = library_pk_hex

    def create_borrowing_event(
        self,
        title: str,
        subject: str = "General",
        loan_days: int = 14,
        reader_card_secret: Optional[str] = None,
        timestamp: Optional[str] = None,
        simulate_tamper: bool = False,
        simulated_hour: Optional[int] = None,
        count_for_burst: bool = True,
    ) -> Dict[str, Any]:
        """
        Build and cryptographically protect a single borrowing event.
        Never attaches permanent reader identity or exact GPS position.
        """
        event_ts = timestamp or datetime.now(timezone.utc).isoformat()
        # Step 12: Rotating temporary pseudonym & temporary IBE identity
        pseudonym = generate_rotating_pseudonym(
            reader_hint=reader_card_secret,
            branch=self.branch,
        )
        ibe_identity = generate_temp_ibe_identity(branch=self.branch)

        # Plaintext borrowing payload (stays inside ciphertexts only!)
        plaintext_payload = {
            "title": title,
            "subject": subject,
            "loan_days": int(loan_days),
            "branch": self.branch,
            "pseudonym": pseudonym,
            "timestamp": event_ts,
            "action": "BORROW",
        }

        # Step 2: AES-256-GCM + HMAC-SHA256 (Encrypt-then-MAC)
        aes_bundle = aes_hmac.encrypt_and_mac(plaintext_payload)

        # Optional tamper simulation for testing Step 3 & Step 13
        if simulate_tamper:
            ct = aes_bundle["ciphertext_b64"]
            flipped = ("A" if ct[0] != "A" else "B") + ct[1:]
            aes_bundle["ciphertext_b64"] = flipped

        # Step 4: IBE encryption to temporary reader identity
        ibe_bundle = ibe.ibe_encrypt(
            ibe_identity,
            {
                "receipt_for": ibe_identity,
                "title": title,
                "branch": self.branch,
                "loan_days": int(loan_days),
            },
        )

        # Step 5: ABE encryption under policy "Librarian AND Branch"
        abe_bundle = abe.encrypt_with_policy(
            {
                "title": title,
                "subject": subject,
                "loan_days": int(loan_days),
                "pseudonym": pseudonym,
                "branch": self.branch,
            },
            branch=self.branch,
        )

        # Step 6: PRE encryption under Home Library public key
        pre_bundle = None
        if self.library_pk_hex:
            pre_bundle = pre.encrypt(
                self.library_pk_hex,
                {
                    "title": title,
                    "subject": subject,
                    "loan_days": int(loan_days),
                    "origin_branch": self.branch,
                    "pseudonym": pseudonym,
                },
            )

        # Step 7: Functional Encryption masked features
        fe_bundle = fe.fe_encrypt_features(title=title, loan_days=int(loan_days))

        # Step 9: SSE encrypted keyword tokens
        sse_tokens = sse.build_encrypted_index(title=title, subject=subject)

        # Step 10: Paillier Homomorphic Encryption metrics
        he_bundle = he.encrypt_loan_metrics(loan_days=int(loan_days))

        packet = {
            "kiosk_id": self.kiosk_id,
            "branch": self.branch,
            "timestamp": event_ts,
            "pseudonym": pseudonym,
            "ibe_identity": ibe_identity,
            "nonce_b64": aes_bundle["nonce_b64"],
            "ciphertext_b64": aes_bundle["ciphertext_b64"],
            "hmac_hex": aes_bundle["hmac_hex"],
            "ibe_bundle": ibe_bundle,
            "abe_bundle": abe_bundle,
            "pre_bundle": pre_bundle,
            "fe_bundle": fe_bundle,
            "sse_tokens": sse_tokens,
            "he_bundle": he_bundle,
            "count_for_burst": count_for_burst,
        }
        if simulated_hour is not None:
            packet["simulated_hour"] = simulated_hour
        return packet

    def send_to_edge(
        self,
        packet: Dict[str, Any],
        edge_url: str = "http://localhost:5000/api/kiosk/submit",
    ) -> Dict[str, Any]:
        """Transmit encrypted event JSON to the Flask edge server."""
        body = json.dumps(packet).encode("utf-8")
        req = urllib.request.Request(
            edge_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return json.loads(err.read().decode("utf-8"))
            except Exception:
                return {"accepted": False, "error": f"HTTP {err.code}"}


def simulate_kiosks(
    count: int = 50,
    library_pk_hex: Optional[str] = None,
    submit_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    edge_url: str = "http://localhost:5000/api/kiosk/submit",
) -> List[Dict[str, Any]]:
    """
    Step 1: Generate ~50 realistic encrypted borrowing events across 3 branches
    (Central, North, South) and 4 kiosks.
    """
    rng = random.Random(42)
    clients = [
        KioskClient(
            kiosk_id=k["kiosk_id"],
            branch=k["branch"],
            library_pk_hex=library_pk_hex,
        )
        for k in KIOSK_FLEET
    ]

    # Weighted popular books so charts show clear realistic distribution
    weights = [18, 16, 15, 13, 10, 9, 8, 7, 6, 5, 4, 4]
    results: List[Dict[str, Any]] = []

    base_time = datetime.now(timezone.utc).replace(hour=14, minute=0, second=0, microsecond=0)

    for i in range(count):
        client = clients[i % len(clients)]
        book = rng.choices(BOOK_CATALOG, weights=weights, k=1)[0]
        loan_days = rng.choice([7, 10, 14, 14, 21, 28])
        # Spread timestamps across daytime operating hours (09:00 - 20:00)
        ts = (base_time - timedelta(days=rng.randint(0, 14), minutes=rng.randint(0, 300))).isoformat()

        packet = client.create_borrowing_event(
            title=book["title"],
            subject=book["subject"],
            loan_days=loan_days,
            reader_card_secret=f"PATRON-CARD-{rng.randint(1000, 9999)}",
            timestamp=ts,
            count_for_burst=False,  # Historical seed data doesn't trigger live burst alarm
        )

        if submit_fn is not None:
            res = submit_fn(packet)
        else:
            res = client.send_to_edge(packet, edge_url=edge_url)
        results.append(res)

    return results


if __name__ == "__main__":
    print("[kiosk.py] Simulating 50 borrowing events across 3 branches and 4 kiosks...")
    demo_pk = pre.keygen("Library")["pk_hex"]
    outcomes = simulate_kiosks(count=50, library_pk_hex=demo_pk)
    accepted = sum(1 for o in outcomes if o.get("accepted"))
    print(f"[kiosk.py] Completed: {accepted}/{len(outcomes)} events accepted by edge.")
