from cybersecurity.analyzers.email_analyzer import analyze_email
from cybersecurity.engine.risk_engine import evaluate


def test_safe_email_low_risk():
    findings = analyze_email(
        subject="Quarterly report",
        sender="colleague@company.com",
        body="Hi team, please find attached the quarterly report for review before Friday's meeting.",
    )
    result = evaluate(findings, "email")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_phishing_email_high_risk():
    findings = analyze_email(
        subject="URGENT: Verify your account now",
        sender="Bank Security <alerts@random-free-mail.tk>",
        body=(
            "Your account has been suspended. Click here immediately to verify your "
            "password and OTP or lose access forever. http://verify-secure-login.tk/confirm"
        ),
    )
    result = evaluate(findings, "email")
    assert result["risk_level"] in ("HIGH", "CRITICAL")
    assert "PHISHING" in result["threat_categories"] or "CREDENTIAL_HARVESTING" in result["threat_categories"]


def test_urgency_word_alone_not_phishing():
    # A single urgency word with no other signals should not alone yield HIGH/CRITICAL
    findings = analyze_email(
        subject="Please respond urgently",
        sender="manager@company.com",
        body="Please respond urgently to confirm your availability for tomorrow's call.",
    )
    result = evaluate(findings, "email")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_reward_scam_detected():
    findings = analyze_email(
        subject="Congratulations!",
        sender="promo@random-mail.tk",
        body="Congratulations! You have won a free gift. Claim your prize now by clicking the link.",
    )
    categories = [f.category for f in findings]
    assert "PHISHING" in categories


def test_sender_domain_mismatch_detected():
    findings = analyze_email(
        subject="Account notice",
        sender="PayPal Support <support@totally-not-paypal.tk>",
        body="Please review your account notice.",
    )
    names = [f.name for f in findings]
    assert "Sender/Domain Mismatch" in names
