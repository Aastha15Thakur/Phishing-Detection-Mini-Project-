from cybersecurity.analyzers.internship_analyzer import analyze_internship
from cybersecurity.analyzers.job_analyzer import analyze_job
from cybersecurity.engine.risk_engine import evaluate


def test_safe_internship_low_risk():
    findings = analyze_internship(
        company_name="Acme Corp",
        recruiter_email="hr@acmecorp.com",
        description="We are hiring for Software Engineer Intern, 6 month internship with stipend, apply via our official careers portal.",
    )
    result = evaluate(findings, "internship")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_fraudulent_internship_high_risk():
    findings = analyze_internship(
        company_name="QuickHire",
        recruiter_email="quickhire.jobs@gmail.com",
        description=(
            "Congratulations you are selected without interview, pay a registration fee "
            "of Rs 999 and send your Aadhaar and OTP to HR to confirm the offer immediately."
        ),
    )
    result = evaluate(findings, "internship")
    assert result["risk_level"] in ("HIGH", "CRITICAL")
    assert "FAKE_INTERNSHIP" in result["threat_categories"]


def test_safe_job_low_risk():
    findings = analyze_job(
        job_url="https://careers.acmecorp.com/jobs/1234",
        job_description="Full time Data Analyst position, competitive salary, benefits included, interview process involves two technical rounds.",
        company_info="Acme Corp, established 2005, enterprise software company.",
    )
    result = evaluate(findings, "job")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_fraudulent_job_high_risk():
    findings = analyze_job(
        job_url="http://job-portal-secure-verify.xyz/apply",
        job_description=(
            "Work from home and earn Rs 50000 per week, no experience needed, pay a "
            "processing fee via UPI to activate your employee ID immediately."
        ),
        company_info="",
    )
    result = evaluate(findings, "job")
    assert result["risk_level"] in ("HIGH", "CRITICAL")


def test_missing_company_info_alone_is_low_severity():
    findings = analyze_job(
        job_url="https://careers.example.com/jobs/1",
        job_description="Great opportunity to join our team as a backend engineer.",
        company_info="",
    )
    result = evaluate(findings, "job")
    # Missing company info alone should not push this to HIGH/CRITICAL
    assert result["risk_level"] in ("LOW", "MEDIUM")
