"""Unit tests: at least one case per public feature function."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.features import (
    at_symbol_count,
    brand_mismatch,
    count_char,
    digit_ratio,
    domain_length,
    double_slash_after_scheme,
    extract_all_features,
    has_suspicious_tld,
    host_is_ip,
    https_in_hostname_anomaly,
    hyphen_count,
    is_free_hosting,
    is_url_shortener,
    load_wordlist,
    path_length,
    subdomain_count,
    suspicious_keyword_hits,
    url_length,
    uses_https,
)

BRANDS = {"paypal", "apple", "google"}
TLDS = {"tk", "xyz", "top", "icu", "click"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co"}
HOSTING = {"vercel.app", "github.io", "netlify.app"}


class TestUrlLength(unittest.TestCase):
    def test_counts_original_string(self) -> None:
        url = "https://example.com/login"
        self.assertEqual(url_length(url), len(url))

    def test_strips_whitespace(self) -> None:
        self.assertEqual(url_length("  https://a.com  "), len("https://a.com"))


class TestDomainLength(unittest.TestCase):
    def test_hostname_without_port(self) -> None:
        self.assertEqual(domain_length("https://www.example.com:443/x"), len("www.example.com"))

    def test_empty_host(self) -> None:
        self.assertEqual(domain_length(""), 0)


class TestPathLength(unittest.TestCase):
    def test_path_only(self) -> None:
        self.assertEqual(path_length("https://example.com/a/b"), len("/a/b"))

    def test_no_path(self) -> None:
        self.assertEqual(path_length("https://example.com"), 0)


class TestSubdomainCount(unittest.TestCase):
    def test_www_is_one(self) -> None:
        self.assertEqual(subdomain_count("https://www.example.com"), 1)

    def test_apex_is_zero(self) -> None:
        self.assertEqual(subdomain_count("https://example.com"), 0)

    def test_nested_subdomains(self) -> None:
        self.assertEqual(subdomain_count("https://login.secure.example.com"), 2)

    def test_compound_tld(self) -> None:
        self.assertEqual(subdomain_count("https://www.paypal.co.uk"), 1)

    def test_ip_is_zero(self) -> None:
        self.assertEqual(subdomain_count("http://192.168.1.1/login"), 0)


class TestHostIsIp(unittest.TestCase):
    def test_ipv4(self) -> None:
        self.assertTrue(host_is_ip("http://192.168.1.1/path"))

    def test_ipv6(self) -> None:
        self.assertTrue(host_is_ip("http://[2001:db8::1]/path"))

    def test_domain(self) -> None:
        self.assertFalse(host_is_ip("https://example.com"))


class TestSpecialChars(unittest.TestCase):
    def test_at_symbol_credential_disguise(self) -> None:
        self.assertEqual(at_symbol_count("http://paypal.com@evil.example/login"), 1)

    def test_hyphen_count(self) -> None:
        self.assertEqual(hyphen_count("http://pay-pal-secure.example.com"), 2)

    def test_count_char_rejects_multichar(self) -> None:
        with self.assertRaises(ValueError):
            count_char("http://a.com", "//")


class TestDoubleSlashAfterScheme(unittest.TestCase):
    def test_extra_slash_in_path(self) -> None:
        self.assertTrue(double_slash_after_scheme("http://evil.example//paypal.com"))

    def test_embedded_url_in_path(self) -> None:
        self.assertTrue(
            double_slash_after_scheme("http://evil.example/http://paypal.com/login")
        )

    def test_normal_url(self) -> None:
        self.assertFalse(double_slash_after_scheme("https://example.com/path"))


class TestSuspiciousKeywords(unittest.TestCase):
    def test_counts_distinct_hits(self) -> None:
        url = "https://example.com/login/verify-account"
        self.assertEqual(suspicious_keyword_hits(url, ("login", "verify", "account")), 3)

    def test_no_hits(self) -> None:
        self.assertEqual(suspicious_keyword_hits("https://example.com/about", ("login",)), 0)


class TestBrandMismatch(unittest.TestCase):
    def test_official_domain_is_not_mismatch(self) -> None:
        self.assertFalse(brand_mismatch("https://www.paypal.com/login", BRANDS))

    def test_brand_in_url_wrong_domain(self) -> None:
        self.assertTrue(brand_mismatch("http://paypal-secure.xyz/login", BRANDS))

    def test_brand_as_subdomain_of_attacker(self) -> None:
        self.assertTrue(brand_mismatch("http://paypal.com.evil.tk/login", BRANDS))

    def test_unrelated_url(self) -> None:
        self.assertFalse(brand_mismatch("https://example.com/", BRANDS))

    def test_ip_host_with_brand(self) -> None:
        self.assertTrue(brand_mismatch("http://192.168.1.1/paypal/login", BRANDS))

    def test_official_cdn_substring_is_not_mismatch(self) -> None:
        self.assertFalse(brand_mismatch("https://dropboxstatic.com/", {"dropbox"}))

    def test_compound_ccTLD_is_not_mismatch(self) -> None:
        self.assertFalse(brand_mismatch("https://google.com.py/", {"google"}))

    def test_hyphenated_spoof_still_mismatch(self) -> None:
        self.assertTrue(brand_mismatch("http://paypal-secure.xyz/login", {"paypal"}))


class TestDigitRatio(unittest.TestCase):
    def test_no_digits(self) -> None:
        self.assertEqual(digit_ratio("http://ab.com"), 0.0)

    def test_known_ratio(self) -> None:
        url = "a1b2"
        self.assertAlmostEqual(digit_ratio(url), 0.5)

    def test_empty(self) -> None:
        self.assertEqual(digit_ratio(""), 0.0)


class TestSuspiciousTld(unittest.TestCase):
    def test_flagged(self) -> None:
        self.assertTrue(has_suspicious_tld("http://paypal-secure.xyz/login", TLDS))

    def test_benign(self) -> None:
        self.assertFalse(has_suspicious_tld("https://www.paypal.com/login", TLDS))

    def test_ip_not_flagged(self) -> None:
        self.assertFalse(has_suspicious_tld("http://192.168.1.1/", TLDS))


class TestUrlShortener(unittest.TestCase):
    def test_bitly(self) -> None:
        self.assertTrue(is_url_shortener("https://bit.ly/abc123", SHORTENERS))

    def test_subdomain_of_shortener(self) -> None:
        self.assertTrue(is_url_shortener("https://www.tinyurl.com/x", SHORTENERS))

    def test_normal_host(self) -> None:
        self.assertFalse(is_url_shortener("https://example.com/x", SHORTENERS))


class TestFreeHosting(unittest.TestCase):
    def test_subdomain_of_platform(self) -> None:
        self.assertTrue(is_free_hosting("https://xxx.vercel.app/login", HOSTING))

    def test_apex_platform(self) -> None:
        self.assertTrue(is_free_hosting("https://vercel.app", HOSTING))

    def test_unrelated_domain(self) -> None:
        self.assertFalse(is_free_hosting("https://paypal.com", HOSTING))


class TestHttps(unittest.TestCase):
    def test_https_scheme(self) -> None:
        self.assertTrue(uses_https("https://example.com"))

    def test_http_scheme(self) -> None:
        self.assertFalse(uses_https("http://example.com"))

    def test_https_in_hostname(self) -> None:
        self.assertTrue(https_in_hostname_anomaly("http://secure-https-login.xyz/"))

    def test_https_only_as_scheme_is_not_anomaly(self) -> None:
        self.assertFalse(https_in_hostname_anomaly("https://www.paypal.com/login"))


class TestExtractAllFeatures(unittest.TestCase):
    EXPECTED_KEYS = {
        "url_length",
        "domain_length",
        "path_length",
        "subdomain_count",
        "host_is_ip",
        "at_symbol_count",
        "hyphen_count",
        "double_slash_after_scheme",
        "suspicious_keyword_hits",
        "brand_mismatch",
        "digit_ratio",
        "has_suspicious_tld",
        "is_url_shortener",
        "is_free_hosting",
        "uses_https",
        "https_in_hostname_anomaly",
    }

    def test_keys_and_types(self) -> None:
        feats = extract_all_features(
            "http://192.168.1.1/paypal-login",
            brands=BRANDS,
            tlds=TLDS,
            shorteners=SHORTENERS,
            hosting=HOSTING,
            keywords=("login",),
        )
        self.assertEqual(set(feats), self.EXPECTED_KEYS)
        self.assertTrue(feats["host_is_ip"])
        self.assertTrue(feats["brand_mismatch"])
        self.assertGreaterEqual(feats["suspicious_keyword_hits"], 1)


class TestLoadWordlist(unittest.TestCase):
    def test_skips_comments_and_strips_dots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tlds.txt"
            path.write_text("# comment\n.xyz\n\nTK\n", encoding="utf-8")
            words = load_wordlist(path, strip_dot=True)
        self.assertEqual(words, frozenset({"xyz", "tk"}))


if __name__ == "__main__":
    unittest.main()
