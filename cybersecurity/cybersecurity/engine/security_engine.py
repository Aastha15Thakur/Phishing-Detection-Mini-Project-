"""
SecurityEngine
===============
The single public entry point teammates should use. Wraps the
analyzers + risk engine + report generator behind one clean interface:

    from cybersecurity import SecurityEngine

    result = SecurityEngine.analyze(
        input_data={
            "type": "email",
            "subject": "...",
            "sender": "...",
            "body": "...",
        },
        ml_result=None,  # or {"prediction": "phishing", "confidence": 0.92}
    )
    result.to_dict()  # -> stable JSON-serializable contract

See cybersecurity/README.md and the top-level INTEGRATION.md for the
full input/output contract.
"""
from typing import Optional, Dict, Any

from cybersecurity.analyzers.email_analyzer import analyze_email
from cybersecurity.analyzers.url_analyzer import analyze_url
from cybersecurity.analyzers.internship_analyzer import analyze_internship
from cybersecurity.analyzers.job_analyzer import analyze_job
from cybersecurity.engine.risk_engine import evaluate
from cybersecurity.engine.security_report import generate_report
from cybersecurity.schemas.security_result import SecurityResult

SUPPORTED_TYPES = {"email", "url", "internship", "job"}


class SecurityEngine:
    """Stateless facade - all methods are static/class-level."""

    @staticmethod
    def analyze(input_data: Dict[str, Any], ml_result: Optional[Dict[str, Any]] = None) -> SecurityResult:
        """
        input_data must contain a "type" key with one of:
            "email", "url", "internship", "job"

        ml_result, if supplied, must look like:
            {"prediction": "phishing" | "safe" | "fraud" | ..., "confidence": 0.0-1.0}

        Returns a SecurityResult (call .to_dict() for a JSON-serializable dict).
        """
        scan_type = (input_data or {}).get("type", "").lower()
        if scan_type not in SUPPORTED_TYPES:
            raise ValueError(f"Unsupported input type '{scan_type}'. Must be one of {sorted(SUPPORTED_TYPES)}.")

        if scan_type == "email":
            findings = analyze_email(
                subject=input_data.get("subject", ""),
                sender=input_data.get("sender", ""),
                body=input_data.get("body", ""),
            )
        elif scan_type == "url":
            findings = analyze_url(input_data.get("url", ""))
        elif scan_type == "internship":
            findings = analyze_internship(
                company_name=input_data.get("company_name", ""),
                recruiter_email=input_data.get("recruiter_email", ""),
                description=input_data.get("description", ""),
                url=input_data.get("url"),
            )
        elif scan_type == "job":
            findings = analyze_job(
                job_url=input_data.get("job_url"),
                job_description=input_data.get("job_description", ""),
                company_info=input_data.get("company_info", ""),
            )
        else:
            findings = []

        evaluation = evaluate(findings, scan_type, ml_result)
        return generate_report(evaluation)
