# Security Testing

## Running the tests

```bash
cd cybersecurity/            # this package's root (contains pytest.ini)
pip install pytest
pytest                       # runs all 42 tests
pytest -v                    # verbose, per-test output
```

## Test files and coverage

| File | Covers |
|---|---|
| `tests/test_url_analyzer.py` | URL analyzer findings; false-positive control for HTTP-alone, TLD-alone, length-alone; multi-signal malicious URL; `@` symbol; brand impersonation |
| `tests/test_email_analyzer.py` | Safe vs. phishing email; urgency-word-alone false-positive control; reward scam detection; sender/domain mismatch |
| `tests/test_text_detectors.py` | Social engineering technique detection (positive + no-false-positive); credential request detection (positive + no-false-positive); financial fraud detection (positive + no-false-positive); free-email-domain-alone is not treated as fraud |
| `tests/test_internship_job_analyzers.py` | Safe vs. fraudulent internship; safe vs. fraudulent job; missing-company-info-alone false-positive control |
| `tests/test_risk_engine.py` | Risk level boundaries; score always in [0,100]; no-findings-no-ML → LOW/0; ML-alone never reaches 100; "safe" ML prediction never increases score; duplicate findings not double-counted; rule+ML combine higher than either alone; diminishing returns for many same-category findings |
| `tests/test_security_engine_integration.py` | End-to-end `SecurityEngine.analyze()` for all four scan types; optional ML integration (with and without); unsupported type raises `ValueError`; output is JSON-serializable |

## Test categories represented

- **SAFE examples** — e.g. a routine work email, a legitimate internship posting, `python.org`.
- **SUSPICIOUS examples** — e.g. a single urgency word with no other signals, an isolated missing-company-info field.
- **PHISHING examples** — multi-signal phishing email with credential requests, urgency, and a suspicious embedded link.
- **MALICIOUS URL examples** — IP-address hosting, brand impersonation, multi-signal combinations.
- **FAKE INTERNSHIP examples** — registration fee + guaranteed selection + credential request.
- **FAKE JOB examples** — unrealistic compensation + processing fee + suspicious portal domain.

## Edge cases tested

- Empty/missing optional fields (e.g. no company info, no application URL).
- Duplicate findings (same category + name) must not be double-counted.
- ML result entirely absent (`ml_result=None`) — module must still function.
- ML result with a "safe"/"benign" prediction — must never increase the score.
- Maximally confident ML "phishing" prediction with zero rule findings — must not alone reach 100.
- Many findings within a single category (diminishing returns, not linear stacking).
- Unsupported `input_data["type"]` — must raise `ValueError`, not silently misbehave.

## False-positive regression tests specifically

Because false-positive control is a first-class requirement (see
`docs/risk-scoring.md`), the suite includes explicit tests asserting
that each of the following, **alone**, does *not* push a result into
HIGH/CRITICAL:

- HTTP instead of HTTPS
- A single suspicious TLD
- URL length alone
- A single urgency word in an email
- A free email domain (Gmail, etc.) for a business contact
- Missing company information alone

## Adding new tests

When adding a new analyzer or rule pattern, add both a **positive**
test (the pattern is detected with reasonable evidence) and a
**negative** test (a similar-but-legitimate example does not trigger a
false positive) — see the existing test files for the pattern to follow.
