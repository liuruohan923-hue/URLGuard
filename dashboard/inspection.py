"""Locate the existing URL features in the exact string submitted to the panel."""

from collections import defaultdict
from urllib.parse import urlparse, urlsplit

from src.features import _ensure_scheme, _registrable_domain, brand_mismatch

# Rule-v2 scores location-aware variants of five of the original 16 features.
RULE_VARIANTS = {
    "has_userinfo": "at_symbol_count",
    "double_slash_in_path": "double_slash_after_scheme",
    "hostname_hyphen_count": "hyphen_count",
    "hostname_keyword_hits": "suspicious_keyword_hits",
    "is_free_hosting_subdomain": "is_free_hosting",
}
LENGTH_FEATURES = {"url_length", "domain_length", "path_length"}


def occurrences(text, term, offset=0):
    """Find substrings using the same lowercase conversion as feature extraction."""
    lower = text.lower()
    offsets = range(len(text))
    if len(lower) != len(text):
        offsets = [index for index, char in enumerate(text) for _ in char.lower()]
    start = lower.find(term)
    while start != -1:
        yield offset + offsets[start], offset + offsets[start + len(term) - 1] + 1
        start = lower.find(term, start + 1)


def suffix_ranges(host, offset, suffixes):
    for suffix in sorted(suffixes, key=lambda name: (-len(name), name)):
        if host.lower() == suffix or host.lower().endswith("." + suffix):
            yield offset + len(host) - len(suffix), offset + len(host)


def inspect_features(url, result, detector):
    features = {name: value for name, value in result["features"].items() if name not in RULE_VARIANTS}
    normalized = _ensure_scheme(url)
    parsed = urlsplit(normalized)
    scheme_end = url.find("://") + 3 if "://" in url and normalized == url else 0
    authority_end = scheme_end + len(parsed.netloc)
    userinfo_end = parsed.netloc.rfind("@") + scheme_end
    host_start = max(scheme_end, userinfo_end + 1)
    authority_host = url[host_start:authority_end]
    if authority_host.startswith("["):
        host_start += 1
        raw_host = authority_host[1:authority_host.index("]")]
    else:
        raw_host = authority_host.split(":", 1)[0]
    host = raw_host.rstrip(".")
    path = urlparse(normalized).path
    scheme = url[:scheme_end]
    domain = _registrable_domain(host.lower())
    subdomain_length = len(host) - len(domain) - 1
    subdomains = [(host_start, host_start + subdomain_length)] if features["subdomain_count"] else []

    def section(start, length):
        return [(start, start + length)] if length else []

    def terms(content, wordlist, start=0):
        return sorted({span for term in wordlist for span in occurrences(content, term, start)})

    mismatched_brands = ()
    if features["brand_mismatch"]:
        mismatched_brands = (brand for brand in detector.brands if brand_mismatch(url, (brand,)))

    spans = {
        "url_length": section(0, len(url)),
        "domain_length": section(host_start, len(host)),
        "path_length": section(authority_end, len(path)),
        "subdomain_count": subdomains,
        "host_is_ip": section(host_start, len(host)) if features["host_is_ip"] else [],
        "at_symbol_count": list(occurrences(url, "@")),
        "hyphen_count": list(occurrences(url, "-")),
        "double_slash_after_scheme": list(occurrences(url[scheme_end:], "//", scheme_end)),
        "suspicious_keyword_hits": terms(url, detector.keywords),
        "brand_mismatch": terms(url, mismatched_brands),
        "digit_ratio": [(i, i + 1) for i, char in enumerate(url) if char.isdigit()],
        "has_suspicious_tld": list(suffix_ranges(host, host_start, detector.tlds)) if features["has_suspicious_tld"] else [],
        "is_url_shortener": list(suffix_ranges(host, host_start, detector.shorteners)),
        "is_free_hosting": list(suffix_ranges(host, host_start, detector.hosting)),
        "uses_https": section(0, len(scheme)),
        "https_in_hostname_anomaly": list(occurrences(host, "https", host_start)),
    }
    variant_spans = {
        "has_userinfo": section(scheme_end, userinfo_end - scheme_end + 1) if userinfo_end >= scheme_end else [],
        "double_slash_in_path": list(occurrences(parsed.path, "//", authority_end)),
        "hostname_hyphen_count": list(occurrences(host, "-", host_start)),
        "hostname_keyword_hits": terms(host, detector.keywords, host_start),
        "is_free_hosting_subdomain": spans["is_free_hosting"],
    }
    clues = {
        "at_symbol_count", "double_slash_after_scheme", "suspicious_keyword_hits",
        "brand_mismatch", "has_suspicious_tld", "host_is_ip", "is_url_shortener",
        "is_free_hosting", "https_in_hostname_anomaly",
    }
    matches = defaultdict(list)
    triggered = set()
    for rule in result["triggered_rules"]:
        source = rule["feature"]
        feature = RULE_VARIANTS.get(source, source)
        triggered.add(feature)
        matches[feature].extend(variant_spans[source] if source in variant_spans else spans[feature])

    # Each character can belong to multiple features. Build the display spans
    # in Python so Unicode offsets stay correct when the browser renders them.
    memberships = [set() for _ in url]
    tones = [0] * len(url)

    def paint(ranges, *, key=None, tone=0):
        for start, end in ranges:
            for index in range(start, end):
                if key is not None:
                    memberships[index].add(key)
                tones[index] = max(tone, tones[index])

    rows = []
    for key, value in features.items():
        clue = (key in clues and bool(value)) or (key == "uses_https" and not value)
        tone = "clue" if clue else "neutral"
        rows.append({"key": key, "value": value, "tone": "rule" if key in triggered else tone})
        paint(spans[key], key=key, tone=int(clue))
        paint(matches[key], key=key, tone=0 if key in LENGTH_FEATURES else 2)

    tone_names = ("neutral", "clue", "rule")
    parts = []
    start = 0
    for index in range(1, len(url) + 1):
        if index == len(url) or (tones[start], memberships[start]) != (tones[index], memberships[index]):
            parts.append({
                "text": url[start:index],
                "tone": tone_names[tones[start]],
                "keys": sorted(memberships[start]),
            })
            start = index
    return rows, parts
