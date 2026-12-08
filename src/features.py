import math
import re
from collections import Counter
from urllib.parse import urlparse

PROTECTED_BRANDS = [
    "google", "paypal", "microsoft", "apple", "amazon",
    "netflix", "facebook", "instagram", "github", "binance",
    "revolut", "ing", "bcr", "brd", "bt24",
]

SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".work"}
SENSITIVE_KEYWORDS = {"login", "verify", "secure", "update", "account", "banking", "confirm", "signin", "wallet"}

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "special_char_count",
    "has_ip_address",
    "is_https",
    "subdomain_depth",
    "shannon_entropy",
    "suspicious_tld",
    "sensitive_keyword_count",
    "min_brand_edit_distance",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if not s2:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def min_typosquatting_distance(hostname: str) -> int:
    """Checks how close domain tokens are to well-known brands without being exact matches."""
    tokens = re.split(r"[.-]", hostname.lower())
    min_dist = 99
    for token in tokens:
        if len(token) < 3 or token in PROTECTED_BRANDS:
            continue
        for brand in PROTECTED_BRANDS:
            dist = levenshtein_distance(token, brand)
            if dist < min_dist:
                min_dist = dist
    return min_dist if min_dist != 99 else 10


def extract_url_features(url: str) -> dict[str, float]:
    normalized = url if "://" in url else f"http://{url}"
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    has_ip = 1.0 if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", hostname) else 0.0
    digits = sum(c.isdigit() for c in url)
    specials = sum(url.count(ch) for ch in ["@", "?", "=", "&", "%", "_", "~"])
    parts = [p for p in hostname.split(".") if p]
    subdomain_depth = max(0, len(parts) - 2)
    suspicious_tld = 1.0 if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0.0

    lower_url = url.lower()
    keyword_hits = sum(1 for kw in SENSITIVE_KEYWORDS if kw in lower_url)

    return {
        "url_length": float(len(url)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "dot_count": float(url.count(".")),
        "hyphen_count": float(hostname.count("-")),
        "digit_count": float(digits),
        "digit_ratio": round(digits / max(1, len(url)), 4),
        "special_char_count": float(specials),
        "has_ip_address": has_ip,
        "is_https": 1.0 if parsed.scheme == "https" else 0.0,
        "subdomain_depth": float(subdomain_depth),
        "shannon_entropy": shannon_entropy(hostname),
        "suspicious_tld": suspicious_tld,
        "sensitive_keyword_count": float(keyword_hits),
        "min_brand_edit_distance": float(min_typosquatting_distance(hostname)),
    }


def vectorize_url(url: str) -> list[float]:
    feats = extract_url_features(url)
    return [feats[name] for name in FEATURE_NAMES]
