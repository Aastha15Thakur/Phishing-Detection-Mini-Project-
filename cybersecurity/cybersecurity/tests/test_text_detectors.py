from cybersecurity.features.text_features import (
    detect_social_engineering, detect_credential_requests, detect_financial_fraud,
)


def test_social_engineering_detects_urgency_and_fear():
    text = "URGENT: your account will be suspended immediately unless you act now."
    techniques = detect_social_engineering(text)
    names = [t.name for t in techniques]
    assert "URGENCY" in names
    assert "FEAR" in names


def test_social_engineering_no_false_positive_on_neutral_text():
    text = "Please review the attached document at your convenience."
    techniques = detect_social_engineering(text)
    assert techniques == []


def test_credential_detector_finds_password_and_otp():
    text = "Please send your password and OTP to verify your identity."
    findings = detect_credential_requests(text)
    names = [f.name for f in findings]
    assert any("Password" in n for n in names)
    assert any("Otp" in n for n in names)


def test_credential_detector_no_false_positive():
    text = "Please review the meeting notes and let me know your thoughts."
    findings = detect_credential_requests(text)
    assert findings == []


def test_financial_fraud_detects_registration_fee():
    text = "Pay a registration fee of Rs 999 to confirm your seat."
    findings = detect_financial_fraud(text)
    categories = [f.category for f in findings]
    assert "FINANCIAL_FRAUD" in categories


def test_financial_fraud_no_false_positive_on_normal_invoice():
    text = "Attached is the invoice for last month's consulting services."
    findings = detect_financial_fraud(text)
    assert findings == []


def test_gmail_address_alone_not_treated_as_fraud():
    from cybersecurity.analyzers.domain_analyzer import analyze_business_contact_domain
    findings = analyze_business_contact_domain("hr@gmail.com", "Acme Corp")
    # Should produce at most a LOW-severity weak-evidence finding, not HIGH
    for f in findings:
        assert f.severity != "HIGH"
