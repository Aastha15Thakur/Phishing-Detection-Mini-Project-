"""
phishing_rules.py
===================
Centralized phishing-specific pattern banks for email analysis
(indicators beyond generic social engineering / credential / fraud
patterns, e.g. reward scams and suspicious-link wording).
"""

REWARD_SCAM_KEYWORDS = [
    "you have won", "congratulations", "free gift", "claim your prize",
    "lottery", "selected for a bonus", "exclusive reward",
]
REWARD_SCAM_WEIGHT = 12
REWARD_SCAM_SEVERITY = "MEDIUM"

SUSPICIOUS_LINK_KEYWORDS = ["login", "verify", "secure", "account", "update", "confirm"]
SUSPICIOUS_LINK_WEIGHT = 10
SUSPICIOUS_LINK_SEVERITY = "MEDIUM"

EMBEDDED_LINK_PRESENCE_WEIGHT = 6
EMBEDDED_LINK_PRESENCE_SEVERITY = "LOW"

# Minimum number of distinct indicator categories required before a
# message can be classified PHISHING outright (false-positive control -
# a single indicator alone yields SUSPICIOUS at most, not PHISHING).
MIN_CATEGORIES_FOR_PHISHING_CLASSIFICATION = 2
