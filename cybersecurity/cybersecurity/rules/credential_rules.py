"""
credential_rules.py
=====================
Centralized keyword banks for credential-harvesting detection.
"""

CREDENTIAL_KEYWORDS = {
    "password": ["password", "your password", "login password"],
    "otp": ["otp", "one-time password", "one-time code", "one time pin"],
    "pin": ["pin number", "atm pin", "card pin"],
    "banking_credentials": ["net banking", "internet banking login", "banking password"],
    "card_details": ["card number", "cvv", "expiry date of card", "debit card details", "credit card details"],
    "login_credentials": ["username and password", "login credentials", "account credentials"],
    "security_questions": ["security question", "mother's maiden name", "secret answer"],
    "recovery_codes": ["recovery code", "backup code", "account recovery key"],
    "government_id": ["aadhaar", "social security number", "ssn", "passport number"],
    "bank_account": ["bank account number", "ifsc code", "account number and ifsc"],
}

CREDENTIAL_FINDING_WEIGHT = 20
CREDENTIAL_FINDING_SEVERITY = "HIGH"
