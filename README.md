# 📚 LibraEdge – Public-Library Edge Kiosk System

> **AI Edge Computing Case Study — Module IV, Case Study 20**

LibraEdge is a privacy-preserving, cryptographically hardened public-library edge kiosk platform built with **Python 3 + Flask** and a modern single-page **HTML/CSS/Vanilla JS + Chart.js** dashboard. Library kiosks record borrowing events, protect reader privacy at the edge, and allow librarians and inter-library partners to search, compute statistics, and enforce access control without ever exposing patron identities or plaintext titles on the edge server.

---

## 🎯 Objective

1. Protect reader borrowing privacy at all times using rotating temporary pseudonyms, branch-only coarse locations, and ciphertext-only edge storage.
2. Demonstrate an end-to-end suite of applied cryptographic schemes (`AES-256-GCM + HMAC`, `IBE`, `ABE`, `PRE`, `FE`, `Honey Encryption`, `SSE`, `Paillier HE`, `JWT + Ticket Handover`) integrated into a single runnable edge system.
3. Detect rogue or compromised kiosks in real time via z-score burst detection, HMAC failure tracking, odd-hour monitoring, and PIN brute-force quarantine.

---

## 🏗️ System Architecture

```text
+-----------------------------------------------------------------------+
|                     LIBRARY KIOSK FLEET (kiosk.py)                    |
|   Central: kiosk-central-01, kiosk-central-02                         |
|   North:   kiosk-north-01       |   South: kiosk-south-01             |
|                                                                       |
|  [1] Rotating Pseudonym + Temp IBE ID (privacy.py)                    |
|  [2] AES-256-GCM + HMAC-SHA256 Encrypt-then-MAC (aes_hmac.py)         |
|  [3] IBE Wrap (ibe.py) + ABE Policy (abe.py) + PRE (pre.py)           |
|  [4] FE Masked Vector (fe.py) + SSE Tokens (sse.py) + Paillier HE     |
+-----------------------------------+-----------------------------------+
                                    | HTTPS / JSON (Ciphertext Only)
                                    v
+-----------------------------------------------------------------------+
|                FLASK EDGE SERVER (library_edge.py)                    |
|                                                                       |
|  1. Quarantine Gate & Anomaly Detector (anomaly.py)                   |
|  2. HMAC-SHA256 Pre-Storage Verification (Rejects Tampered Packets)   |
|  3. Data Minimisation Filter (Drops Card IDs, Names, Exact GPS)       |
|  4. SQLite Ciphertext Store (libraedge.db - Zero Plaintext Titles)    |
|  5. Blind Edge Services:                                              |
|     - SSE Trapdoor Matcher     - Paillier HE Ciphertext Aggregator    |
|     - PRE Blind Re-Encryptor   - FE Masked Feature Evaluator          |
+-----------------+---------------------------------+-------------------+
                  |                                 |
                  v                                 v
+-----------------------------------+   +-------------------------------+
|  AUTHORIZED LIBRARIAN DASHBOARD   |   | INTER-LIBRARY PARTNER STAFF   |
|  - Session Login + City JWT       |   | - Receives PRE Re-Encrypted   |
|  - Mobile QR Ticket Handover      |   |   Record via rk(A -> B)       |
|  - ABE "Librarian AND Branch"     |   | - Decrypts with sk_B without  |
|  - Charts, Honey PIN, Privacy Audit|  |   Edge ever seeing plaintext  |
+-----------------------------------+   +-------------------------------+
```

---

## 🚀 Quick Start (Run Locally)

```bash
pip install -r requirements.txt
python library_edge.py
```

Then open **http://localhost:5000** in your browser.

On first launch, `library_edge.py` automatically initializes `libraedge.db` and runs `simulate_kiosks()` to seed **50 realistic borrowing events** across **3 branches** (`Central`, `North`, `South`) and **4 kiosks** using titles such as *Wings of Fire*, *The Alchemist*, *Atomic Habits*, and *Clean Code*.

You can also run the standalone kiosk simulator against a running edge server:

```bash
python kiosk.py
```

---

## 🧩 Implementation of All 14 Steps

| Step | Module / File | How It Is Implemented |
| :--- | :--- | :--- |
| **1** | `kiosk.py`, `library_edge.py` | `KioskClient` builds & signs encrypted borrowing packets; `simulate_kiosks(50)` seeds 3 branches & 4 kiosks; `library_edge.py` exposes the Flask REST API & serves the UI. |
| **2** | `crypto_modules/aes_hmac.py` | Encrypts JSON payloads using `AESGCM` (AES-256-GCM) with a random 96-bit nonce and computes an outer `HMAC-SHA256` over `(nonce \|\| ciphertext)` (Encrypt-then-MAC). |
| **3** | `library_edge.py`, `aes_hmac.py` | Edge verifies `HMAC-SHA256` first via constant-time `hmac.compare_digest`; rejects tampered packets before storage and persists only ciphertext + minimized metadata in SQLite. |
| **4** | `crypto_modules/ibe.py` | Encrypts receipts to temporary identities (`reader-tmp-<rand>@branchCentral#2026-12`). Uses an educational PKG master secret + HKDF-SHA256 derivation (production uses Boneh-Franklin pairings). |
| **5** | `crypto_modules/abe.py` | Enforces policy **`Librarian AND Branch`**. Attribute keys are cryptographically bound to `{role, branch}`; UI tests display green **ALLOWED** vs red **DENIED** badges. |
| **6** | `crypto_modules/pre.py` | Hybrid BBS98 ElGamal-style PRE over a 1536-bit RFC 3526 safe prime (`keygen`, `rekey`, `encrypt`, `re_encrypt`, `decrypt`). Edge blindly transforms `c1' = c1^rk mod P` for Inter-Library B. |
| **7** | `crypto_modules/fe.py` | Functional Encryption issues `fk_popular` and `fk_avg_loan` that evaluate only aggregate title counts or average loan duration over masked shares without exposing individual records. |
| **8** | `crypto_modules/honey.py` | Honey Encryption Distribution-Transforming Encoder (DTE) over 4-digit PINs + kiosk profiles. Any wrong PIN guess cleanly decrypts to a plausible fake PIN & message. |
| **9** | `crypto_modules/sse.py` | Builds an HMAC-SHA256 keyword index per record; librarians submit opaque trapdoors to `POST /api/search` so the edge matches without knowing the search keyword. |
| **10** | `crypto_modules/he.py` | Uses `phe.paillier` to encrypt `loan_flag=1` and `loan_days`. The edge sums ciphertexts homomorphically per branch and only the library private key decrypts the totals. |
| **11** | `crypto_modules/auth.py` | Implements Flask session login, PyJWT `HS256` City-Service JWT with expiry, and a 120s one-time mobile handover ticket + inline SVG QR code (`/api/auth/ticket`, `/api/auth/redeem`). |
| **12** | `privacy.py` | Generates rotating unlinkable pseudonyms (`psn-...`), strips permanent reader IDs and GPS coordinates, stores branch-only location, and powers the live **Privacy Audit** panel. |
| **13** | `anomaly.py` | Tracks per-kiosk z-score event rates, HMAC failures, odd-hour submissions (outside `07:00–22:00`), and PIN brute-force attempts; automatically quarantines rogue kiosks (`HTTP 403`). |
| **14** | `library_edge.py` (`/api/demo/run`) | One-click **"Run Full Demo"** executes all 6 pipeline stages (`kiosk -> edge -> SSE -> FE/HE -> PRE -> attack quarantine`) with animated UI progress and live server console logs. |

---

## 🌐 REST API Reference

- `POST /api/kiosk/submit` — Verify HMAC & ingest encrypted kiosk borrowing event
- `GET /api/records` — List stored ciphertext records & minimized metadata
- `POST /api/search` — Match SSE HMAC trapdoor against encrypted keyword index
- `GET /api/fe/popular` — Functional Encryption popular-titles tally
- `GET /api/fe/avg_loan` — Functional Encryption average loan duration
- `GET /api/he/branch_stats` — Paillier Homomorphic Encryption branch totals
- `POST /api/abe/decrypt` — Test `"Librarian AND Branch"` ABE access policy
- `POST /api/ibe/demo` — Extract PKG temporary identity key & decrypt IBE receipt
- `POST /api/pre/rekey` — Issue `rk(A -> B)` for inter-library sharing
- `POST /api/pre/share` — Blindly re-encrypt record on edge & decrypt at Library B
- `POST /api/honey/try_pin` — Test Honey Encryption PIN or 3-wrong-PIN decoy demo
- `POST /api/auth/login`, `POST /api/auth/jwt`, `POST /api/auth/ticket`, `POST /api/auth/redeem` — Session, JWT & QR handover endpoints
- `GET /api/anomaly/status`, `POST /api/attack/simulate`, `POST /api/anomaly/reset` — Anomaly monitoring & attack simulation
- `GET /api/privacy/audit` — Live SQLite privacy compliance report
- `POST /api/demo/run` — Run the full 6-stage automated end-to-end demo

---

## 🖥️ UI & Sample Outputs

- **Dashboard**: Purple-to-pink-to-orange gradient header, 4 KPI counters, Chart.js bar chart of FE popular titles, doughnut chart of Paillier HE loans per branch, and quick IBE receipt inspector.
- **Kiosk Simulator**: Displays the live transformation from plaintext book event to `psn-...` pseudonym, AES-256-GCM ciphertext, HMAC-SHA256 tag, and stripped PII fields.
- **Anomaly Monitor**: Green `ACTIVE` and red `QUARANTINED` kiosk cards with z-scores (`z >= 2.5`), HMAC failure counters, and one-click attack simulators.
- **Sample Console Output**:
  ```text
  [18:05:12] [STEP 1] Database empty — running simulate_kiosks(50) across 3 branches & 4 kiosks...
  [18:05:13] [STEP 3] Seeded 50 HMAC-verified ciphertext records into SQLite (libraedge.db).
  [18:05:20] [STEP 9] SSE edge matched trapdoor '7a8c91d0e4b12f...' -> 11 encrypted record(s) (keyword hidden from edge).
  [18:05:24] [STEP 6] PRE edge re-encrypted record #51 (blindly) -> Inter-Library B decrypted successfully.
  [18:05:25] [STEP 13] QUARANTINED 'kiosk-south-01': Repeated HMAC failures (3 >= 3)
  ```

---

## ✅ Conclusion

LibraEdge demonstrates how public-library edge kiosks can deliver rich analytics, inter-library collaboration, and real-time threat detection while maintaining strict cryptographic reader privacy—ensuring the edge server stores and processes **only authenticated ciphertexts and minimized metadata**.
