# Threat Model — SecureCheck AI Cybersecurity Module

This document describes the threat model for the cybersecurity/
security-engineering layer of SecureCheck AI. It focuses on the threats
this module is designed to **detect** (phishing, fraud, etc. targeting
end users), plus the smaller set of threats **against the module
itself** as a piece of software.

## Assets

| Asset | Description | Sensitivity |
|---|---|---|
| User credentials | Passwords/tokens users might be tricked into revealing via a phishing message the system analyzes | High (not stored by this module — see note below) |
| User-submitted email/URL/job content | The raw text/URLs submitted for analysis | Medium — may contain personal data |
| Scan results / security reports | Risk scores, findings, explanations | Low-Medium |
| Rule/weight configuration | `rules/*.py` — the detection logic itself | Medium — if leaked/tampered, could be used to craft evasive phishing content |

**Note:** this module itself does not persist any data — it is a pure
function of its input. Storage of user accounts and scan history is
the backend/database teammate's responsibility (see `INTEGRATION.md`).

## Threats being detected (the system's purpose)

- **Phishing** — deceptive email attempting to harvest credentials or
  trigger a harmful action.
- **Credential harvesting** — explicit requests for passwords, OTPs,
  PINs, banking details, etc.
- **Social engineering** — manipulation via urgency, fear, authority
  impersonation, reward lures, scarcity, secrecy requests.
- **Financial fraud** — upfront payment requests, fake refund schemes,
  gift-card/crypto payment requests, disguised as internships, jobs,
  or account-related fees.
- **Malicious URLs** — links using structural red flags (IP-address
  hosting, brand impersonation, excessive subdomains/hyphens,
  suspicious TLDs, punycode, URL shorteners) associated with phishing
  infrastructure.
- **Impersonation** — sender, domain, or company identity that does
  not match the claimed brand/organization.
- **Fake internships / fake jobs / fake job portals** — recruitment
  content combining the above patterns (fees, credential requests,
  unrealistic claims, guaranteed selection, suspicious domains).

## Attack surfaces (of the detection target, i.e. what this module analyzes)

| Surface | Description |
|---|---|
| Email content | Subject, sender, body, embedded links |
| URLs | Full URL string (scheme, hostname, path, query) |
| Internship/job listings | Company info, recruiter contact, description, application URL |
| API integration boundary | The `input_data` dict / `ml_result` dict passed into `SecurityEngine.analyze()` |

## Mitigations implemented

| Threat / risk | Mitigation |
|---|---|
| Phishing / credential harvesting / financial fraud / social engineering in submitted content | Multi-signal detection across rules/, findings fused by risk engine (this module's core purpose) |
| False positives causing user distrust or unnecessary alarm | Diminishing-returns scoring, minimum-category thresholds for hard classification, weak single-indicator weights — see `docs/risk-scoring.md` |
| Injection / malformed input into the analysis pipeline | All analyzer functions accept plain strings and treat them as inert data — never executed, evaluated, or used to build shell/SQL/etc. commands |
| Sensitive data over-retention | This module does not persist any input or output; the backend teammate is responsible for minimizing stored data (see integration contract) |
| Evasion via tampering with detection rules | Rules are centralized and version-controlled in `rules/*.py`; changes are reviewable in source control (not runtime-configurable by end users) |

## Threats **against** this module (STRIDE-style, applied loosely — not every category fits a pure-analysis library)

| STRIDE category | Applicability | Notes |
|---|---|---|
| Spoofing | N/A directly | Handled at the auth layer by the backend teammate, out of scope here |
| Tampering | Low | Rules live in source-controlled Python files; no runtime rule-injection endpoint exists in this module |
| Repudiation | N/A | No persistence/logging in this module — out of scope |
| Information Disclosure | Low | Module does not log or persist submitted content; callers (backend) are responsible for what they store |
| Denial of Service | Low-Medium | Analysis is CPU-bound and O(n) in input length; length limits should be enforced at the API boundary (backend/ML-service responsibility) before calling this module |
| Elevation of Privilege | N/A | This module has no concept of users/permissions |

## Out of scope for this module

- Authentication, authorization, session management (backend team).
- Data storage, retention policy enforcement (backend team).
- Network-level protections, rate limiting, TLS termination (backend/infra).
- Active/offensive security testing of any kind (explicitly disallowed
  — see the Ethical Boundaries section of the package README).
