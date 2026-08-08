"""
demo_samples.py
=================
Runnable demo showing SecurityEngine.analyze() against a representative
set of SAFE, SUSPICIOUS, and malicious/fraudulent samples across all
four scan types. Useful for a live college demonstration.

Run with:
    python -m cybersecurity.examples.demo_samples
"""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cybersecurity import SecurityEngine

SAMPLES = [
    ("SAFE EMAIL", {
        "type": "email",
        "subject": "Quarterly report",
        "sender": "colleague@company.com",
        "body": "Hi team, please find attached the quarterly report for review before Friday's meeting.",
    }),
    ("SUSPICIOUS EMAIL", {
        "type": "email",
        "subject": "Please respond urgently",
        "sender": "manager@company.com",
        "body": "Please respond urgently to confirm your availability for tomorrow's call.",
    }),
    ("PHISHING EMAIL", {
        "type": "email",
        "subject": "URGENT: Verify your account now",
        "sender": "Bank Security <alerts@random-free-mail.tk>",
        "body": "Your account has been suspended. Click here immediately to verify your password and OTP or lose access forever. http://verify-secure-login.tk/confirm",
    }),
    ("SAFE URL", {"type": "url", "url": "https://www.python.org/downloads/"}),
    ("SUSPICIOUS URL", {"type": "url", "url": "http://myofferpage.info/claim?ref=1"}),
    ("MALICIOUS URL", {
        "type": "url",
        "url": "http://192.168.1.1-secure-login.verify-account.tk/update?user=1&pass=2&id=3&token=4",
    }),
    ("FAKE INTERNSHIP", {
        "type": "internship",
        "company_name": "QuickHire",
        "recruiter_email": "quickhire.jobs@gmail.com",
        "description": "Congratulations you are selected without interview, pay a registration fee of Rs 999 and send your Aadhaar and OTP to HR to confirm the offer immediately.",
    }),
    ("SUSPICIOUS JOB OFFER", {
        "type": "job",
        "job_url": "http://job-portal-secure-verify.xyz/apply",
        "job_description": "Work from home and earn Rs 50000 per week, no experience needed, pay a processing fee via UPI to activate your employee ID immediately.",
        "company_info": "",
    }),
]


def main():
    for label, input_data in SAMPLES:
        result = SecurityEngine.analyze(input_data)
        d = result.to_dict()
        print("=" * 70)
        print(label)
        print("-" * 70)
        print(f"Risk Score : {d['risk_score']}/100")
        print(f"Risk Level : {d['risk_level']}")
        print(f"Threats    : {', '.join(d['threat_categories'])}")
        print(f"Findings   : {len(d['findings'])}")
        for f in d["findings"]:
            print(f"  - [{f['severity']}] {f['name']} ({f['category']})")
        print("Explanation:")
        for line in d["explanation"]:
            print(f"  {line}")
        print("Recommendations:")
        for r in d["recommendations"]:
            print(f"  - {r}")
        print()


if __name__ == "__main__":
    main()
