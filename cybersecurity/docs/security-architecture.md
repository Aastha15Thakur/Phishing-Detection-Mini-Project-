# Security Architecture — Cybersecurity Module

## Design principles

1. **Passive analysis only.** No component of this module ever sends
   a network request, fetches a URL, executes untrusted content, or
   interacts with any external system. All analysis is a pure
   transformation of the input string(s) supplied by the caller.
2. **Stateless.** `SecurityEngine.analyze()` has no side effects and
   no persistent state between calls. Every call is independent.
3. **Single source of truth for scoring logic.** Only
   `engine/risk_engine.py` computes the final numeric score. Analyzers
   never assign a score directly to a "verdict" — they only produce
   `Finding` objects with a *contribution weight*, which the risk
   engine fuses.
4. **Centralized, reviewable rules.** All keyword banks and weights
   live under `rules/`, not scattered through analyzer code, so the
   detection logic is auditable in one place per topic.
5. **Explainability by construction.** Every `Finding` carries
   `category`, `severity`, `description`, `evidence`, `score`, and
   `recommendation` — nothing is a black-box number.

## Component responsibilities

| Component | Responsibility |
|---|---|
| `features/` | Pure feature extraction (URL parsing, email field parsing, keyword-hit detection). No scoring, no verdicts. |
| `analyzers/` | Combine one or more `features/` outputs into a `list[Finding]` for one input type (email/url/internship/job). |
| `rules/` | Centralized keyword banks, weights, thresholds — the only place "magic numbers" should live. |
| `engine/risk_engine.py` | Fuses `list[Finding]` (+ optional `ml_result`) into a final score/level. De-duplicates findings. Applies diminishing returns per category. |
| `engine/threat_classifier.py` | Maps findings + risk level into one or more `ThreatCategory` labels. |
| `engine/security_report.py` | Formats the risk engine's raw dict into the stable `SecurityResult` contract. |
| `engine/security_engine.py` | Public facade (`SecurityEngine.analyze`) — the only entry point other teammates should import. |
| `schemas/` | Shared dataclasses: `Finding`, `Technique`, `MLResult`, `SecurityResult`. |

## Data flow

```
raw input dict
    │
    ▼
SecurityEngine.analyze(input_data, ml_result=None)
    │
    ├─► dispatch by input_data["type"] to the matching analyzer
    │       (analyzers/email_analyzer.py | url_analyzer.py | internship_analyzer.py | job_analyzer.py)
    │
    ▼
list[Finding]              (each Finding: category, severity, description, evidence, score, recommendation)
    │
    ▼
engine/risk_engine.evaluate(findings, scan_type, ml_result)
    │  1. de-duplicate findings by (category, name)
    │  2. group by category, apply saturating curve per category  → rule_component
    │  3. fold in optional ml_result (bounded share)               → ml_component
    │  4. final_score = clamp(rule_component + ml_component, 0, 100)
    │  5. classify_risk_level(final_score)
    │
    ▼
engine/threat_classifier.classify_threats(...)  → list[str] threat categories
    │
    ▼
engine/security_report.generate_report(...)  → SecurityResult
    │
    ▼
result.to_dict()  → stable JSON-serializable contract for backend/frontend
```

## Why analysis is passive/static only

Actively fetching or crawling a URL supplied by an untrusted user
would itself be a security risk (SSRF-style exposure, interacting with
attacker-controlled infrastructure, potential legal/ethical issues of
"testing" a live phishing site). This module therefore restricts URL
analysis strictly to parsing the URL **string** — scheme, hostname,
path, query, character composition — never issuing a network request.
This is a deliberate, permanent design constraint, not a temporary
limitation to be "fixed" later. See `docs/threat-model.md` and the
package README's Ethical Boundaries section.

## Extensibility

New analyzers or rule categories can be added without touching the
risk engine: any analyzer that returns `list[Finding]` (using the
existing `category`/`severity`/`score` conventions) will be
automatically scored and classified correctly, since the engine
operates generically over findings rather than per-analyzer-type logic.
