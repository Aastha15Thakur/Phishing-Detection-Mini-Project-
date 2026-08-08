"""
fraud_rules.py
================
Centralized keyword banks for financial fraud detection - registration
fees, deposits, gift cards, crypto payment requests, etc. Especially
relevant to fake internship and fake job analysis.
"""

FRAUD_PAYMENT_KEYWORDS = {
    "registration_fee": ["registration fee", "processing fee", "activation fee", "application fee"],
    "security_deposit": ["security deposit", "refundable deposit", "caution fee", "caution deposit"],
    "payment_before_employment": ["pay before you start", "pay to confirm your seat", "pay to secure",
                                    "transfer the training fee", "deposit rs", "deposit $"],
    "gift_card_request": ["gift card", "itunes card", "google play card", "amazon gift card"],
    "crypto_request": ["bitcoin", "crypto payment", "usdt", "wallet address", "cryptocurrency payment"],
    "bank_transfer_request": ["wire transfer", "neft transfer", "upi payment to", "bank transfer to"],
    "suspicious_refund": ["refundable after", "we will refund", "refund guaranteed after joining"],
}

FRAUD_FINDING_WEIGHT = 22
FRAUD_FINDING_SEVERITY = "HIGH"

UNREALISTIC_COMPENSATION_KEYWORDS = [
    "earn rs", "earn $", "per day guaranteed", "per week guaranteed", "100% guaranteed",
    "guaranteed income", "no experience needed high pay", "unlimited earning",
]
UNREALISTIC_COMPENSATION_WEIGHT = 14
UNREALISTIC_COMPENSATION_SEVERITY = "MEDIUM"

NO_INTERVIEW_KEYWORDS = ["without interview", "no interview required", "selected without interview",
                           "shortlisted without interview"]
NO_INTERVIEW_WEIGHT = 12
NO_INTERVIEW_SEVERITY = "MEDIUM"
