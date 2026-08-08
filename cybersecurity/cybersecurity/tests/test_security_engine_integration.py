from cybersecurity import SecurityEngine


def test_engine_email_safe():
    result = SecurityEngine.analyze({
        "type": "email",
        "subject": "Meeting notes",
        "sender": "colleague@company.com",
        "body": "Attached are the notes from today's meeting.",
    })
    d = result.to_dict()
    assert d["risk_level"] in ("LOW", "MEDIUM")
    assert "SAFE" in d["threat_categories"] or d["risk_level"] != "CRITICAL"


def test_engine_email_phishing():
    result = SecurityEngine.analyze({
        "type": "email",
        "subject": "URGENT: Verify your account now",
        "sender": "Bank Security <alerts@random-free-mail.tk>",
        "body": "Your account has been suspended. Send your password and OTP immediately or lose access forever. http://verify-secure-login.tk/confirm",
    })
    d = result.to_dict()
    assert d["risk_level"] in ("HIGH", "CRITICAL")
    assert len(d["findings"]) > 0
    assert len(d["explanation"]) > 0
    assert len(d["recommendations"]) > 0


def test_engine_url():
    result = SecurityEngine.analyze({"type": "url", "url": "http://192.168.1.1-secure.verify.tk/login"})
    d = result.to_dict()
    assert d["risk_level"] in ("MEDIUM", "HIGH", "CRITICAL")


def test_engine_internship_fraud():
    result = SecurityEngine.analyze({
        "type": "internship",
        "company_name": "QuickHire",
        "recruiter_email": "quickhire.jobs@gmail.com",
        "description": "Pay a registration fee of Rs 999, guaranteed selection without interview, send OTP to confirm.",
    })
    d = result.to_dict()
    assert d["risk_level"] in ("HIGH", "CRITICAL")
    assert "FAKE_INTERNSHIP" in d["threat_categories"]


def test_engine_job_fraud():
    result = SecurityEngine.analyze({
        "type": "job",
        "job_url": "http://job-portal-secure-verify.xyz/apply",
        "job_description": "Earn Rs 50000 per week, no experience needed, pay a processing fee to activate your ID.",
        "company_info": "",
    })
    d = result.to_dict()
    assert d["risk_level"] in ("HIGH", "CRITICAL")


def test_engine_accepts_optional_ml_result():
    result = SecurityEngine.analyze(
        {"type": "email", "subject": "Test", "sender": "a@b.com", "body": "Hello"},
        ml_result={"prediction": "phishing", "confidence": 0.93},
    )
    d = result.to_dict()
    assert d["ml_result"]["prediction"] == "phishing"
    assert d["ml_result"]["confidence"] == 0.93


def test_engine_works_without_ml_result():
    result = SecurityEngine.analyze({"type": "url", "url": "https://example.com"})
    d = result.to_dict()
    assert d["ml_result"] is None


def test_engine_rejects_unsupported_type():
    import pytest
    with pytest.raises(ValueError):
        SecurityEngine.analyze({"type": "sms", "text": "hi"})


def test_engine_output_is_json_serializable():
    import json
    result = SecurityEngine.analyze({"type": "url", "url": "https://example.com"})
    json.dumps(result.to_dict())  # should not raise
