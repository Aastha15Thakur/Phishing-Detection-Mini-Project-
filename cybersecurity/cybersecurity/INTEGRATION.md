# INTEGRATION.md — Cybersecurity Module Integration Contract

This document tells the **ML** and **backend/database** teammates
exactly how to integrate with the cybersecurity module built in this
repository. The module has no dependency on either of your code —
you depend on it, not the other way around.

## Installation / import

The module is a plain Python package with **zero third-party
dependencies** (standard library only). Copy or install the
`cybersecurity/` directory into your project (e.g. as a git submodule,
a path dependency, or by pip-installing it if you choose to package
it), then:

```python
from cybersecurity import SecurityEngine
```

## The contract: INPUT → CYBERSECURITY ENGINE → OUTPUT

### 1. Call it directly (no ML)

```python
result = SecurityEngine.analyze(input_data)
output = result.to_dict()
```

### 2. Call it with your ML result (optional)

```python
ml_result = {"prediction": "phishing", "confidence": 0.93}  # your model's output
result = SecurityEngine.analyze(input_data, ml_result=ml_result)
output = result.to_dict()
```

`ml_result` is entirely optional. Pass `None` (or omit it) if the ML
model hasn't been integrated yet, isn't ready, or fails at runtime —
the security engine produces a fully valid, explainable result on
rule-based evidence alone.

**`ml_result` shape (for the ML teammate):**

```python
{
    "prediction": "phishing",   # any string; only values in
                                 # {"safe","legitimate","benign","not_phishing","ham"}
                                 # are treated as a negative/safe prediction -
                                 # anything else (e.g. "phishing", "fraud", "malicious")
                                 # is treated as a positive/risk prediction
    "confidence": 0.93,          # float in [0.0, 1.0]
}
```

### `input_data` shape by scan type (for backend/API teammate)

**Email:**
```python
{
    "type": "email",
    "subject": "...",
    "sender": "...",     # e.g. "Bank Security <alerts@example.com>" or just an email
    "body": "...",
}
```

**URL:**
```python
{
    "type": "url",
    "url": "https://example.com/path?query=1",
}
```

**Internship:**
```python
{
    "type": "internship",
    "company_name": "...",
    "recruiter_email": "...",
    "description": "...",
    "url": "https://...",   # optional
}
```

**Job:**
```python
{
    "type": "job",
    "job_url": "https://...",       # optional
    "job_description": "...",
    "company_info": "...",
}
```

Any missing field can be omitted or passed as an empty string — every
field is optional at the Python level (defaults to `""`/`None`), though
each analyzer works best with as much of the input as you can supply.
Input **length limits** and validation for API-boundary concerns
(e.g. max request body size) should be enforced by the backend/API
layer before calling this module — this module does not itself throttle
or truncate input.

### Output shape (`result.to_dict()`)

```python
{
    "risk_score": 84,                      # int, 0-100
    "risk_level": "CRITICAL",              # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    "threat_categories": ["PHISHING", "CREDENTIAL_HARVESTING"],  # list[str], can be multiple
    "findings": [
        {
            "id": "FIND-0001",
            "category": "CREDENTIAL_HARVESTING",
            "name": "Password Request",
            "severity": "HIGH",
            "description": "The message requests sensitive information: password.",
            "evidence": "password, your password",
            "score": 20,
            "recommendation": "Never share your password in response to an unsolicited message."
        }
        # ... more findings
    ],
    "explanation": [
        "9 security finding(s) were identified across the following categories: ...",
        "Combined, these signals indicate a high likelihood of: ...",
    ],
    "recommendations": [
        "Do not click links, download attachments, or take the requested action.",
        "..."
    ],
    "ml_result": {"prediction": "phishing", "confidence": 0.93}   # or null if not supplied
}
```

This is a plain dict of JSON-serializable primitives (`str`, `int`,
`float`, `list`, `dict`, `None`) — safe to `json.dumps()` directly or
return from a FastAPI/Flask/Express-proxied endpoint.

## Suggested integration points

- **ML teammate:** after training/inference, wrap your model's output
  as `{"prediction": ..., "confidence": ...}` and pass it into
  `SecurityEngine.analyze(input_data, ml_result=...)`. You do not need
  to understand or modify the scoring logic — see `docs/risk-scoring.md`
  if you're curious how your result is weighted (bounded, minority
  share of the final score, by design).
- **Backend teammate:** call `SecurityEngine.analyze()` from your
  Python-facing API layer (e.g. inside your FastAPI/Flask service, or
  via a subprocess/RPC call from Node if you keep this module
  Python-only). Persist `result.to_dict()` (or the relevant subset) in
  your `Scan` collection/table. This module never talks to a database
  itself — that stays entirely your responsibility.
- **Error handling:** `SecurityEngine.analyze()` raises `ValueError` if
  `input_data["type"]` is not one of `email`/`url`/`internship`/`job`.
  Catch this at your API boundary and return an appropriate 4xx error.

## What this module explicitly does NOT do

- Does not call any database, network, or external service.
- Does not perform authentication/authorization.
- Does not store or log any input or output.
- Does not train, load, or require any ML model.
- Does not fetch/crawl the URLs it analyzes.

## Versioning

Current version: `cybersecurity.__version__ == "1.0.0"`. Treat the
`SecurityResult.to_dict()` shape documented above as a stable contract
— if it needs to change, bump the version and communicate the change
to the team before other modules depend on new fields.
