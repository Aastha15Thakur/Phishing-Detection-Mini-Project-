# Detection Methodology

## General approach

Every analyzer follows the same pattern: extract structural/textual
features from the input, compare them against centralized rule
patterns (`rules/*.py`), and emit a `Finding` for each pattern that
matches. No analyzer decides a final verdict — that is the risk
engine's job (see `risk-scoring.md`).

## Email phishing detection (`analyzers/email_analyzer.py`)

Signals combined:
- **Social engineering techniques** (urgency, fear, authority
  impersonation, reward lure, scarcity, secrecy request, unusual
  contact channel, financial pressure) — `features/text_features.py::social_engineering_findings`, patterns in `rules/social_engineering_rules.py`.
- **Credential harvesting requests** (password, OTP, PIN, banking
  credentials, card details, security questions, recovery codes,
  government ID, bank account) — `features/text_features.py::detect_credential_requests`, patterns in `rules/credential_rules.py`.
- **Financial fraud patterns** (fees, deposits, gift cards, crypto,
  wire transfer requests) — `features/text_features.py::detect_financial_fraud`, patterns in `rules/fraud_rules.py`.
- **Reward/prize scam wording** — phishing-specific, `rules/phishing_rules.py`.
- **Sender/domain mismatch** — display name references a known brand
  but the sending domain doesn't match that brand's official domain,
  or a brand claim comes from a free consumer email domain —
  `analyzers/domain_analyzer.py::analyze_sender_domain`.
- **Embedded links** — presence is a weak signal on its own; links
  with suspicious wording (login/verify/secure/account/update) are a
  stronger signal; the first embedded link is additionally run through
  the full passive URL analyzer.

## URL / website detection (`analyzers/url_analyzer.py`)

Purely structural, passive parsing of the URL string
(`features/url_features.py`) — no network requests are ever made.
Signals: IP-address hostname, missing HTTPS, `@` symbol, suspicious
TLD, URL-shortener domains, excessive subdomains/hyphens, multiple
sensitive keywords, brand impersonation (keyword match without
matching the brand's actual domain), excessive length, suspicious
query strings, punycode hostnames, mismatched percent-encoded content.

Each of these is individually a **weak** signal (see
`rules/url_rules.py` weight comments) — a URL is only pushed toward
HIGH/CRITICAL when multiple signals combine, per the risk engine's
saturating-curve scoring.

## Fake internship detection (`analyzers/internship_analyzer.py`)

Combines the same social-engineering / credential / financial-fraud
detectors used for email, plus:
- **Business contact domain check** — recruiter using a free email
  domain while claiming to represent a named company (weak evidence
  alone; see `analyzers/domain_analyzer.py::analyze_business_contact_domain`).
- **Optional application URL** — if supplied, run through the full
  passive URL analyzer.
- **Missing company information** — weak/low-severity signal only.

## Fake job / job portal detection (`analyzers/job_analyzer.py`)

Same shared text detectors, plus:
- **Job portal URL structural analysis** (full passive URL analyzer).
- **Company/domain mismatch** — the stated company name does not
  appear related to the job portal's hostname (weak evidence, low
  severity — many legitimate companies use third-party ATS domains).
- **Missing company information.**

## Shared detectors (`features/text_features.py`)

These three functions are intentionally shared across email,
internship, and job analyzers rather than duplicated, since the
underlying manipulation patterns (urgency, credential requests,
payment requests) recur across all of them:

- `detect_social_engineering(text)` → `list[Technique]`
- `detect_credential_requests(text)` → `list[Finding]`
- `detect_financial_fraud(text)` → `list[Finding]`

## Deliberately avoided approaches

- **Naive single-keyword-equals-verdict.** No analyzer ever does
  `if "urgent" in text: return "PHISHING"`. Every keyword hit produces
  a bounded-weight `Finding`; only the risk engine, looking at the
  full picture, decides the level.
- **`if prediction == phishing: score = 100`.** See `risk-scoring.md`
  — ML input (when supplied) never single-handedly determines the
  score or level.
