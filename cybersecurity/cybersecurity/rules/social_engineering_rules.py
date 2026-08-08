"""
social_engineering_rules.py
=============================
Centralized keyword/pattern banks and weights for social-engineering
technique detection. No magic numbers should live in the detector code.
"""

TECHNIQUE_PATTERNS = {
    "URGENCY": {
        "keywords": ["urgent", "immediately", "act now", "act fast", "right away",
                     "as soon as possible", "asap", "expire", "final notice", "last chance",
                     "within 24 hours", "within 12 hours", "today only", "limited seats",
                     "limited time"],
        "severity": "MEDIUM",
        "weight": 10,
    },
    "FEAR": {
        "keywords": ["suspend", "suspended", "terminate", "terminated", "account will be locked",
                     "permanently closed", "legal action", "lawsuit", "penalty", "closed",
                     "unauthorized access detected"],
        "severity": "HIGH",
        "weight": 14,
    },
    "AUTHORITY_IMPERSONATION": {
        "keywords": ["security team", "official notice", "government", "irs", "tax department",
                     "law enforcement", "compliance department", "bank security", "hr department"],
        "severity": "MEDIUM",
        "weight": 10,
    },
    "REWARD_LURE": {
        "keywords": ["you have won", "congratulations", "free gift", "claim your prize",
                     "lottery", "selected for a bonus", "exclusive reward", "guaranteed selection",
                     "guaranteed job", "guaranteed placement"],
        "severity": "MEDIUM",
        "weight": 12,
    },
    "SCARCITY": {
        "keywords": ["limited seats available", "only a few left", "offer ends soon",
                     "hurry", "before it expires", "last opportunity", "golden opportunity"],
        "severity": "LOW",
        "weight": 8,
    },
    "SECRECY_REQUEST": {
        "keywords": ["do not tell anyone", "keep this confidential", "don't inform your bank",
                     "do not share this with", "keep this between us"],
        "severity": "HIGH",
        "weight": 16,
    },
    "UNUSUAL_CHANNEL": {
        "keywords": ["contact us on whatsapp", "whatsapp only", "telegram only",
                     "message us on telegram", "personal number only"],
        "severity": "LOW",
        "weight": 8,
    },
    "FINANCIAL_PRESSURE": {
        "keywords": ["pay now", "transfer the", "processing fee", "registration fee",
                     "security deposit", "activation fee", "caution fee", "training fee"],
        "severity": "HIGH",
        "weight": 16,
    },
}
