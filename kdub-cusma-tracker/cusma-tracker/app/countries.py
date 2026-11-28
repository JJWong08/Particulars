"""Single source of truth for country aliases and ISO codes.

Consulted by claim extraction (llm.py) and reconciliation (reconcile.py) so
that a literal two-letter code printed on a document (e.g. "Country of
origin: CA") is handled identically everywhere. Before this module existed,
llm.py's alias map and reconcile.py's TWO_LETTER_CODES disagreed, silently
dropping valid codes.
"""
from __future__ import annotations

import re
import unicodedata

ISO_CODES = {"CA", "US", "MX", "CN", "TW", "DE", "FR", "GB", "IT", "JP", "KR",
             "IN", "BR", "VN", "TH", "PH"}

ALIASES = {
    "canada": "CA", "cdn": "CA", "canadaca": "CA",
    "usa": "US", "us": "US", "unitedstates": "US", "etatsunis": "US",
    "mexico": "MX", "mexique": "MX",
    "china": "CN", "chine": "CN",
    "taiwan": "TW",
    "germany": "DE", "allemagne": "DE", "deutschland": "DE",
    "france": "FR",
}

LOCATION_KEYWORDS = [
    (("indiana", "usa", "u.s.", "united states", "ohio", "michigan", "texas",
      "dayton", "sterling heights"), "US"),
    (("québec", "quebec", "canada", "ontario", "shawinigan", "hamilton",
      "brantford", "mississauga", "kitchener", "salaberry"), "CA"),
    (("mexico", "saltillo", "coahuila"), "MX"),
]


def strip_accents(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s)
                   if not unicodedata.combining(c))


def normalize_country(raw: str) -> str | None:
    """Normalize a printed country value to an ISO-3166 alpha-2 code.

    Accepts literal two-letter codes (on-document style) and full names in
    English or French. Returns None when the value is not recognizable -
    the caller must treat that as 'unknown', never guess.
    """
    if not raw:
        return None
    v = raw.strip()
    if len(v) == 2 and v.upper() in ISO_CODES:
        return v.upper()
    key = re.sub(r"[^a-z]", "", strip_accents(raw).lower())
    if not key:
        return None
    return ALIASES.get(key)


def country_from_location(raw: str) -> str | None:
    """Infer a country from free text such as 'Melted and poured at: Gary, Indiana, USA'."""
    if not raw:
        return None
    t = strip_accents(raw).lower()
    for keywords, code in LOCATION_KEYWORDS:
        if any(w in t for w in keywords):
            return code
    return None
