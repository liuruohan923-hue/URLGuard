"""URL-string feature extractors.

Each public function takes a URL string (and optional wordlists) and returns a
scalar. No network I/O. Wordlists are injected as arguments so tests stay
isolated; ``extract_all_features`` loads ``config/*.txt`` when lists are omitted.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence, Set as AbstractSet
from pathlib import Path
from urllib.parse import urlparse

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"

# Multi-part public suffixes so "www.paypal.co.uk" counts as one subdomain, not two.
_COMPOUND_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "co.nz",
        "co.in",
        "com.br",
        "co.kr",
        "com.cn",
        "com.hk",
        "com.tw",
        "co.za",
        "com.py",
        "com.pr",
        "co.ve",
        "com.ve",
        "com.pk",
        "co.id",
        "com.co",
        "com.ng",
        "co.ke",
        "com.my",
        "com.tr",
        "co.il",
        "com.sg",
        "co.th",
        "com.vn",
        "com.ph",
        "com.pe",
        "com.ec",
        "com.uy",
        "com.ar",
        "co.cr",
    }
)

DEFAULT_KEYWORDS: tuple[str, ...] = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "confirm",
    "bank",
    "signin",
    "sign-in",
    "wp-admin",
    "password",
    "webscr",
    "billing",
    "wallet",
    "recover",
    "unlock",
    "credential",
    "authenticate",
)


def load_wordlist(path: str | Path, *, strip_dot: bool = False) -> frozenset[str]:
    """Load a one-term-per-line wordlist. Blank lines and ``#`` comments are skipped."""
    items: list[str] = []
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            line = line.lower()
            if strip_dot:
                line = line.lstrip(".")
            items.append(line)
    return frozenset(items)


def default_brands() -> frozenset[str]:
    return load_wordlist(CONFIG_DIR / "brands.txt")


def default_tlds() -> frozenset[str]:
    return load_wordlist(CONFIG_DIR / "suspicious_tlds.txt", strip_dot=True)


def default_shorteners() -> frozenset[str]:
    return load_wordlist(CONFIG_DIR / "url_shorteners.txt", strip_dot=True)


def default_hosting() -> frozenset[str]:
    return load_wordlist(CONFIG_DIR / "free_hosting.txt", strip_dot=True)


def default_keywords() -> tuple[str, ...]:
    path = CONFIG_DIR / "suspicious_keywords.txt"
    if path.is_file():
        return tuple(sorted(load_wordlist(path)))
    return DEFAULT_KEYWORDS


def _ensure_scheme(url: str) -> str:
    text = url.strip()
    if not text:
        return text
    parsed = urlparse(text)
    if parsed.scheme and parsed.netloc:
        return text
    if "://" not in text:
        return "http://" + text
    return text


def _hostname(url: str) -> str:
    parsed = urlparse(_ensure_scheme(url))
    host = parsed.hostname or ""
    return host.lower().rstrip(".")


def _registrable_domain(host: str) -> str:
    """Heuristic registrable domain (not a full Public Suffix List)."""
    if not host:
        return ""
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _COMPOUND_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _second_level_label(host: str) -> str:
    registrable = _registrable_domain(host)
    if not registrable:
        return ""
    return registrable.split(".")[0]


# ---------------------------------------------------------------------------
# Length / structure
# ---------------------------------------------------------------------------


def url_length(url: str) -> int:
    """Length of the original (stripped) URL string, without injecting a scheme."""
    return len(url.strip())


def domain_length(url: str) -> int:
    return len(_hostname(url))


def path_length(url: str) -> int:
    return len(urlparse(_ensure_scheme(url)).path)


def subdomain_count(url: str) -> int:
    if host_is_ip(url):
        return 0
    host = _hostname(url)
    if not host:
        return 0
    parts = [p for p in host.split(".") if p]
    registrable_labels = len(_registrable_domain(host).split(".")) if host else 0
    return max(0, len(parts) - registrable_labels)


# ---------------------------------------------------------------------------
# Host form
# ---------------------------------------------------------------------------


def host_is_ip(url: str) -> bool:
    host = _hostname(url)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def uses_https(url: str) -> bool:
    return urlparse(_ensure_scheme(url)).scheme.lower() == "https"


def https_in_hostname_anomaly(url: str) -> bool:
    """True when the hostname itself contains the substring 'https' (scheme excluded)."""
    return "https" in _hostname(url)


# ---------------------------------------------------------------------------
# Special characters
# ---------------------------------------------------------------------------


def count_char(url: str, char: str) -> int:
    if len(char) != 1:
        raise ValueError("char must be a single character")
    return url.strip().count(char)


def at_symbol_count(url: str) -> int:
    return count_char(url, "@")


def hyphen_count(url: str) -> int:
    return count_char(url, "-")


def double_slash_after_scheme(url: str) -> bool:
    """True if '//' appears after the first scheme '://' (path/host disguise)."""
    stripped = url.strip()
    lowered = stripped.lower()
    marker = "://"
    idx = lowered.find(marker)
    rest = stripped[idx + len(marker) :] if idx != -1 else stripped
    return "//" in rest


# ---------------------------------------------------------------------------
# Lexical signals
# ---------------------------------------------------------------------------


def suspicious_keyword_hits(
    url: str, keywords: Sequence[str] | None = None
) -> int:
    """Count of distinct suspicious keywords that appear as substrings (case-insensitive)."""
    terms = keywords if keywords is not None else DEFAULT_KEYWORDS
    lowered = url.strip().lower()
    return sum(1 for term in terms if term.lower() in lowered)


def digit_ratio(url: str) -> float:
    text = url.strip()
    if not text:
        return 0.0
    digits = sum(1 for ch in text if ch.isdigit())
    return digits / len(text)


def has_suspicious_tld(url: str, tlds: AbstractSet[str] | Iterable[str]) -> bool:
    if host_is_ip(url):
        return False
    host = _hostname(url)
    if not host:
        return False
    normalized = {t.lower().lstrip(".") for t in tlds}
    parts = [p for p in host.split(".") if p]
    if not parts:
        return False
    if parts[-1] in normalized:
        return True
    if len(parts) >= 2 and ".".join(parts[-2:]) in normalized:
        return True
    return False


def is_url_shortener(url: str, shorteners: AbstractSet[str] | Iterable[str]) -> bool:
    host = _hostname(url)
    if not host:
        return False
    for raw in shorteners:
        short = raw.lower().lstrip(".")
        if not short:
            continue
        if host == short or host.endswith("." + short):
            return True
    return False


def is_free_hosting(url: str, hosting: AbstractSet[str] | Iterable[str]) -> bool:
    """True if the hostname is a free-hosting platform or a subdomain of one."""
    host = _hostname(url)
    if not host:
        return False
    for raw in hosting:
        suffix = raw.lower().lstrip(".")
        if not suffix:
            continue
        if host == suffix or host.endswith("." + suffix):
            return True
    return False


def brand_mismatch(url: str, brands: AbstractSet[str] | Iterable[str]) -> bool:
    """True if a brand name appears in the URL but the registrable SLD is not that brand.

    ``https://www.paypal.com/...`` → False (SLD is paypal).
    ``https://dropboxstatic.com/`` → False (SLD contains the brand; official CDN).
    ``http://paypal-secure.xyz/login`` → True (hyphenated SLD is not treated as official).
    """
    brand_set = {b.lower() for b in brands}
    if not brand_set:
        return False
    lowered = url.strip().lower()
    host = _hostname(url)
    sld = "" if host_is_ip(url) else _second_level_label(host)

    for brand in brand_set:
        if brand not in lowered:
            continue
        if sld == brand:
            continue
        # Official CDN / affiliate hosts concatenate the brand into one label
        # (dropboxstatic, aboutamazon). Hyphenated spoofs like paypal-secure stay mismatches.
        if brand in sld and "-" not in sld:
            continue
        return True
    return False


# ---------------------------------------------------------------------------
# Bundle
# ---------------------------------------------------------------------------


def extract_all_features(
    url: str,
    *,
    brands: AbstractSet[str] | Iterable[str] | None = None,
    tlds: AbstractSet[str] | Iterable[str] | None = None,
    shorteners: AbstractSet[str] | Iterable[str] | None = None,
    hosting: AbstractSet[str] | Iterable[str] | None = None,
    keywords: Sequence[str] | None = None,
) -> dict[str, int | float | bool]:
    """Return the full feature vector used by the rule engine."""
    brand_set: AbstractSet[str] = (
        frozenset(brands) if brands is not None else default_brands()
    )
    tld_set: AbstractSet[str] = frozenset(tlds) if tlds is not None else default_tlds()
    short_set: AbstractSet[str] = (
        frozenset(shorteners) if shorteners is not None else default_shorteners()
    )
    hosting_set: AbstractSet[str] = (
        frozenset(hosting) if hosting is not None else default_hosting()
    )
    keyword_list: Sequence[str] = (
        keywords if keywords is not None else default_keywords()
    )

    return {
        "url_length": url_length(url),
        "domain_length": domain_length(url),
        "path_length": path_length(url),
        "subdomain_count": subdomain_count(url),
        "host_is_ip": host_is_ip(url),
        "at_symbol_count": at_symbol_count(url),
        "hyphen_count": hyphen_count(url),
        "double_slash_after_scheme": double_slash_after_scheme(url),
        "suspicious_keyword_hits": suspicious_keyword_hits(url, keyword_list),
        "brand_mismatch": brand_mismatch(url, brand_set),
        "digit_ratio": digit_ratio(url),
        "has_suspicious_tld": has_suspicious_tld(url, tld_set),
        "is_url_shortener": is_url_shortener(url, short_set),
        "is_free_hosting": is_free_hosting(url, hosting_set),
        "uses_https": uses_https(url),
        "https_in_hostname_anomaly": https_in_hostname_anomaly(url),
    }
