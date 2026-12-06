from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>'\"\)\]]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|top|xyz|info|biz|ru|tk|ml|ga|cf|gq|icu|buzz|click|link|shop|club|live|online|site|vip|work|support|app|gov|edu)\b(?:/[^\s<>'\"\)\]]*)?",
    re.IGNORECASE,
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "t.ly",
}

RISKY_TLDS = {
    "top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "buzz", "click",
    "work", "vip", "club", "loan", "win", "bid", "rest", "surf", "cfd", "sbs",
    "cyou", "monster", "ru", "su", "pw", "cc", "info", "support",
}

KNOWN_BRANDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "chase",
    "wellsfargo", "bankofamerica", "citibank", "usps", "fedex", "dhl", "ups",
    "irs", "coinbase", "binance", "metamask", "ledger", "uniswap", "docusign",
    "dropbox", "linkedin", "instagram", "whatsapp", "telegram", "stripe",
    "venmo", "zelle", "cashapp", "robinhood", "steam", "discord", "geek squad",
    "norton", "mcafee", "ezpass", "fastrak", "icici", "hdfc", "sbi",
]

URGENCY_PATTERNS = [
    r"\b(?:urgent|immediately|right away|within \d+ hours?|within \d+ minutes?|expires? today|final notice|last warning|act now|account (?:suspended|locked|disabled|compromised|terminated)|action required|verify now|limited time|before midnight|legal action|arrest warrant)\b",
]
CREDENTIAL_PATTERNS = [
    r"\b(?:verify your (?:account|identity|password|login|wallet|kyc)|confirm your (?:ssn|pin|password|card|cvv|billing)|seed phrase|recovery phrase|12-word|24-word|private key|one[- ]time (?:code|passcode|password)|otp|2fa code|mfa code|unlock your account|reset your credentials)\b",
]
PAYMENT_PATTERNS = [
    r"\b(?:gift ?cards?|apple card|google play card|steam card|wire transfer|western union|moneygram|bitcoin|btc|usdt|eth|crypto(?:currency)? wallet|processing fee|customs fee|redelivery fee|clearance fee|unpaid toll|upfront deposit|tax refund|overdue invoice|routing number|iban|zelle|cashapp)\b",
]
GREED_OFFER_PATTERNS = [
    r"\b(?:congratulations|you(?:'ve| have) won|selected winner|guaranteed (?:profit|return|income)|double your|free airdrop|claim your (?:reward|prize|bonus|tokens?)|work from home.*\$\d+|daily payout|no experience required|100% risk[- ]free)\b",
]
SECRECY_ISOLATION_PATTERNS = [
    r"\b(?:do not tell|don't tell anyone|keep this confidential|between us|stay on the line|don't hang up|move to (?:telegram|whatsapp|signal)|text me on whatsapp|contact via telegram|download (?:anydesk|teamviewer|ultraviewer|rustdesk|quicksupport))\b",
]
MITIGATING_PATTERNS = [
    r"\b(?:do not share (?:this|your) (?:code|otp|password|pin)|never ask for your password|sign in directly (?:at|via) our official|if you didn't request this|you can safely ignore|no action is needed|unsubscribe|manage preferences)\b",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_urls(text: str) -> list[str]:
    seen = []
    for match in URL_REGEX.findall(text or ""):
        cleaned = match.rstrip(".,;:!?)\"'")
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    return seen


def normalize_homoglyphs(domain: str) -> tuple[str, bool]:
    """Detects non-ASCII confusables and common leetspeak/visually similar substitutions."""
    confusable_map = {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ν": "v", "α": "a",
        "ο": "o", "ρ": "p", "τ": "t", "κ": "k", "ｍ": "m", "ｎ": "n",
    }
    has_non_ascii = any(ord(ch) > 127 for ch in domain)
    replaced = "".join(confusable_map.get(ch, ch) for ch in domain.lower())
    replaced = (
        replaced.replace("rn", "m")
        .replace("vv", "w")
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
    )
    return replaced, has_non_ascii or ("xn--" in domain.lower())


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _count_matches(patterns: list[str], text: str) -> int:
    return sum(len(re.findall(pat, text, re.IGNORECASE)) for pat in patterns)


def extract_text_numeric_features(text: str) -> np.ndarray:
    t = text or ""
    lower = t.lower()
    urls = extract_urls(t)
    length = max(len(t), 1)
    words = re.findall(r"\b\w+\b", t)
    word_count = max(len(words), 1)
    upper_chars = sum(1 for c in t if c.isupper())
    digits = sum(1 for c in t if c.isdigit())
    exclamations = t.count("!")
    currencies = len(re.findall(r"[$€£₹¥]|\b(?:usd|usdt|btc|eth)\b", lower))
    phone_numbers = len(re.findall(r"(?:\+?\d[\d\s\-()]{7,}\d)", t))

    urgency_hits = _count_matches(URGENCY_PATTERNS, t)
    cred_hits = _count_matches(CREDENTIAL_PATTERNS, t)
    payment_hits = _count_matches(PAYMENT_PATTERNS, t)
    greed_hits = _count_matches(GREED_OFFER_PATTERNS, t)
    secrecy_hits = _count_matches(SECRECY_ISOLATION_PATTERNS, t)
    mitigating_hits = _count_matches(MITIGATING_PATTERNS, t)

    has_shortener = 0
    has_risky_tld = 0
    has_ip_url = 0
    has_brand_mismatch_url = 0
    for u in urls:
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.hostname or "").lower()
        if any(host == s or host.endswith(f".{s}") for s in SHORTENER_DOMAINS):
            has_shortener = 1
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in RISKY_TLDS:
            has_risky_tld = 1
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            has_ip_url = 1
        parts = host.split(".")
        reg = ".".join(parts[-2:]) if len(parts) >= 2 else host
        for b in KNOWN_BRANDS:
            b_clean = b.replace(" ", "")
            if b_clean in host and b_clean not in reg.split(".")[0]:
                has_brand_mismatch_url = 1

    brand_mentions = sum(1 for b in KNOWN_BRANDS if b in lower)
    all_caps_words = sum(1 for w in words if len(w) >= 3 and w.isupper())

    return np.array(
        [
            min(length / 1000.0, 3.0),
            min(word_count / 200.0, 3.0),
            upper_chars / length,
            digits / length,
            min(exclamations / 5.0, 2.0),
            min(all_caps_words / 5.0, 2.0),
            min(len(urls) / 4.0, 2.0),
            float(has_shortener),
            float(has_risky_tld),
            float(has_ip_url),
            float(has_brand_mismatch_url),
            min(currencies / 4.0, 2.0),
            min(phone_numbers / 3.0, 2.0),
            min(urgency_hits / 3.0, 2.0),
            min(cred_hits / 3.0, 2.0),
            min(payment_hits / 3.0, 2.0),
            min(greed_hits / 3.0, 2.0),
            min(secrecy_hits / 3.0, 2.0),
            min(mitigating_hits / 3.0, 2.0),
            min(brand_mentions / 3.0, 2.0),
        ],
        dtype=np.float64,
    )


def extract_url_numeric_features(url: str) -> np.ndarray:
    raw = (url or "").strip()
    normalized = raw if "://" in raw else f"http://{raw}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if parts else ""
    reg_label = parts[-2] if len(parts) >= 2 else host
    subdomain_count = max(len(parts) - 2, 0)

    is_https = 1.0 if parsed.scheme.lower() == "https" else 0.0
    is_ip = 1.0 if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) else 0.0
    has_at = 1.0 if "@" in raw else 0.0
    has_punycode = 1.0 if ("xn--" in host or any(ord(c) > 127 for c in host)) else 0.0
    is_shortener = 1.0 if any(host == s or host.endswith(f".{s}") for s in SHORTENER_DOMAINS) else 0.0
    risky_tld = 1.0 if tld in RISKY_TLDS else 0.0
    has_non_std_port = 1.0 if (parsed.port not in (None, 80, 443)) else 0.0

    hyphens_in_host = host.count("-")
    digits_in_host = sum(c.isdigit() for c in host)
    host_len = len(host)
    url_len = len(raw)
    path_depth = len([p for p in path.split("/") if p])

    brand_in_subdomain = 0.0
    brand_typosquat = 0.0
    norm_reg, _ = normalize_homoglyphs(reg_label)
    for b in KNOWN_BRANDS:
        bc = b.replace(" ", "")
        if len(bc) < 4:
            continue
        if bc in ".".join(parts[:-2]) and bc != reg_label:
            brand_in_subdomain = 1.0
        if bc in reg_label and bc != reg_label and len(reg_label) > len(bc) + 2:
            brand_typosquat = 1.0
        elif bc != reg_label and (levenshtein(reg_label, bc) == 1 or (norm_reg == bc and reg_label != bc)):
            brand_typosquat = 1.0

    suspicious_kw = len(
        re.findall(
            r"(?:login|signin|verify|secure|update|account|auth|wallet|confirm|billing|support|claim|airdrop|unlock|webscr|password|recover)",
            f"{host}{path}?{query}".lower(),
        )
    )
    host_entropy = shannon_entropy(host)

    return np.array(
        [
            min(url_len / 120.0, 2.5),
            min(host_len / 50.0, 2.5),
            min(subdomain_count / 4.0, 2.0),
            min(hyphens_in_host / 4.0, 2.0),
            digits_in_host / max(host_len, 1),
            min(path_depth / 6.0, 2.0),
            is_https,
            is_ip,
            has_at,
            has_punycode,
            is_shortener,
            risky_tld,
            has_non_std_port,
            brand_in_subdomain,
            brand_typosquat,
            min(suspicious_kw / 4.0, 2.0),
            host_entropy / 5.0,
        ],
        dtype=np.float64,
    )


class TextFeatureMatrix(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.vstack([extract_text_numeric_features(x) for x in X])


class URLFeatureMatrix(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.vstack([extract_url_numeric_features(x) for x in X])
