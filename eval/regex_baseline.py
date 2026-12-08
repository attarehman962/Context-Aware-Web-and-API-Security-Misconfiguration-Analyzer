"""Keyword/regex sensitivity baseline for the Section 9.3 evaluation.

A deliberately simple, *honest* baseline of the kind a typical scanner uses:
whole-word keyword matching, highest matching class wins, anything unmatched is
LOW. Two variants are provided:

* :func:`classify` -- plain baseline (``Y`` in the report). No abbreviation
  expansion: ``usr`` does not match ``user``.
* :func:`classify_expanded` -- the same keyword logic, but tokens are first
  expanded with the *same* abbreviation table the NLP classifier uses
  (``app.core.sensitivity._ABBREVIATIONS``). This isolates how much of the NLP
  gain comes from the abbreviation table versus the embedding layer.

The classifier under test is never imported for scoring here; only the shared
abbreviation dictionary is reused by the expanded variant, read-only.
"""

from __future__ import annotations

import re

# Whole-word keyword families, most sensitive first. A path is assigned the
# highest-ranked class that has any matching token.
CRITICAL_WORDS = {
    "password", "passwd", "login", "logout", "auth", "token", "mfa", "otp",
    "payment", "pay", "transaction", "transfer", "admin", "secret", "config",
    "credential", "credentials", "vault", "key", "billing", "card", "ssn",
}
HIGH_WORDS = {
    "user", "users", "account", "accounts", "profile", "order", "orders",
    "invoice", "customer", "employee", "address", "phone", "email", "dob",
}
MEDIUM_WORDS = {
    "search", "settings", "setting", "notification", "notifications", "cart",
    "preferences", "preference", "message", "messages", "feed", "favourite",
    "favourites", "tag", "layout",
}

# Rank so a path matching several families takes the most sensitive.
_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}


def tokenize(path: str) -> list[str]:
    """Split a path on '/', '-', '_' and '.' into lowercase tokens."""
    return [t for t in re.split(r"[/\-_.]+", path.lower()) if t]


def _classify_tokens(tokens: list[str]) -> str:
    """Highest-ranked class among the families the tokens match."""
    token_set = set(tokens)
    best = "LOW"
    for words, label in (
        (CRITICAL_WORDS, "CRITICAL"),
        (HIGH_WORDS, "HIGH"),
        (MEDIUM_WORDS, "MEDIUM"),
    ):
        if token_set & words and _RANK[label] > _RANK[best]:
            best = label
    return best


def classify(path: str) -> str:
    """Plain regex baseline (report ``Y``): no abbreviation expansion."""
    return _classify_tokens(tokenize(path))


def classify_expanded(path: str, abbreviations: dict[str, str]) -> str:
    """Regex baseline after expanding tokens with the NLP abbreviation table."""
    expanded: list[str] = []
    for tok in tokenize(path):
        expanded.extend(str(abbreviations.get(tok, tok)).split())
    return _classify_tokens(expanded)
