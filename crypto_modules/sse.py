"""
sse.py — Searchable Symmetric Encryption (SSE) via HMAC keyword tokens (Step 9).

Builds an encrypted keyword index from book titles and subjects without storing
plaintext words at the edge. Librarians compute an HMAC trapdoor locally for a
search keyword and submit ONLY the trapdoor token to the edge server.
The edge matches records containing that token without ever learning the keyword.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import List

# Secret SSE indexing key held by the library (kiosks & authorized librarians; NOT edge)
_SSE_INDEX_KEY = hashlib.sha256(b"libraedge-sse-hmac-index-key-2026").digest()

_STOPWORDS = {"the", "a", "an", "of", "and", "in", "to", "for", "on", "with"}


def _tokenize(text: str) -> List[str]:
    words = re.findall(r"[a-z0-9]+", (text or "").lower())
    tokens = [w for w in words if len(w) >= 2 and w not in _STOPWORDS]
    # Also include normalized full phrase if multi-word
    full = " ".join(words).strip()
    if full and full not in tokens:
        tokens.append(full)
    return list(dict.fromkeys(tokens))


def generate_trapdoor(keyword: str) -> str:
    """
    Step 9: Compute an opaque HMAC-SHA256 trapdoor token for a search keyword.
    """
    normalized = " ".join(re.findall(r"[a-z0-9]+", (keyword or "").lower())).strip()
    return hmac.new(_SSE_INDEX_KEY, normalized.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def build_encrypted_index(title: str, subject: str) -> List[str]:
    """
    Step 9: Build an encrypted keyword token list for a borrowing event's title & subject.
    Stored on the edge server instead of plaintext title/subject keywords.
    """
    keywords = set(_tokenize(title) + _tokenize(subject))
    return sorted(generate_trapdoor(kw) for kw in keywords if kw)


def edge_match_trapdoor(record_tokens: List[str], trapdoor: str) -> bool:
    """
    Step 9: Edge server compares opaque trapdoor against stored encrypted index tokens
    without learning the underlying plaintext search word.
    """
    return (trapdoor or "").strip().lower() in {t.lower() for t in (record_tokens or [])}
