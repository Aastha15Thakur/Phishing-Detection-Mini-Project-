"""
url_rules.py
=============
Centralized rule weights and constants for URL/domain analysis.
No magic numbers should live inside url_analyzer.py or domain_analyzer.py -
they should reference this module.
"""

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "info", "click",
    "link", "work", "loan", "win", "download", "review", "country", "kim",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "shorte.st", "cutt.ly", "rebrand.ly",
}

SENSITIVE_URL_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm", "banking",
    "signin", "webscr", "password", "suspend", "unlock", "billing", "refund",
    "claim", "reward", "gift",
]

BRAND_KEYWORDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook", "netflix",
    "linkedin", "bankofamerica", "irs", "instagram", "whatsapp",
]

# Score contribution weights (0-100 scale, pre-fusion). Kept deliberately
# moderate so that no SINGLE weak indicator alone can push a URL past the
# LOW/MEDIUM boundary - see false-positive control tests.
URL_RULE_WEIGHTS = {
    "ip_address_hostname": 22,
    "no_https": 8,               # intentionally low: HTTP alone must never be "malicious"
    "at_symbol": 18,
    "suspicious_tld": 12,        # intentionally low: TLD alone must never be "malicious"
    "url_shortener": 10,
    "excessive_subdomains": 10,
    "excessive_hyphens": 8,
    "sensitive_keywords_multi": 14,
    "brand_impersonation": 20,
    "long_url": 6,               # intentionally low: length alone must never be "malicious"
    "suspicious_query": 6,
    "punycode_hostname": 16,
    "encoded_characters": 8,
}

# Thresholds used within the URL analyzer itself
EXCESSIVE_SUBDOMAIN_THRESHOLD = 3
EXCESSIVE_HYPHEN_THRESHOLD = 3
LONG_URL_THRESHOLD = 90
SENSITIVE_KEYWORD_MULTI_THRESHOLD = 2
