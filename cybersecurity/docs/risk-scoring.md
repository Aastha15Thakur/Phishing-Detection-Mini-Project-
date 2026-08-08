# Risk Scoring Methodology

## Formula

```
final_score = clamp( rule_component + ml_component, 0, 100 )
risk_level  = classify_risk_level(final_score)
```

| Risk Level | Score range |
|---|---|
| LOW | 0–25 |
| MEDIUM | 26–50 |
| HIGH | 51–75 |
| CRITICAL | 76–100 |

## `rule_component` (majority weight, budget = 65 of 100)

1. **De-duplication.** Findings are de-duplicated by `(category, name)`
   before scoring, so an analyzer accidentally emitting the same
   finding twice (or a finding appearing via two code paths, e.g. an
   embedded-URL finding also surfaced through the standalone URL
   analyzer) is never counted twice.
2. **Group by category.** Remaining findings are grouped by
   `category` (e.g. `CREDENTIAL_HARVESTING`, `SOCIAL_ENGINEERING`,
   `MALICIOUS_URL`, `FINANCIAL_FRAUD`, `IMPERSONATION`).
3. **Per-category budget.** The total 65-point rule budget is split
   across however many distinct categories fired (with some overlap
   headroom, capped at 65), giving each category a `per_category_budget`.
4. **Saturating curve per category.** Within a category, raw summed
   weights are passed through:

   ```
   scale = per_category_budget * 0.5
   saturated = per_category_budget * (1 - e^(-raw_total / scale))
   ```

   This means:
   - A single weak finding (e.g. "No HTTPS", weight 8) contributes only
     a small amount — nowhere near the category budget.
   - Several genuine findings in the same category (e.g. 5+ real URL
     red flags) can still approach the category's full budget, so a
     URL with many legitimate structural problems is correctly scored
     HIGH/CRITICAL even though every individual signal is "weak" in
     isolation.
   - This is diminishing returns, not a hard cap — it rewards more
     evidence without letting duplicate near-identical evidence pad
     the score linearly.
5. **Sum and cap.** Per-category saturated values are summed and
   capped at 65.

## `ml_component` (minority weight, budget = 35 of 100, optional)

```python
if ml_result is None:
    ml_component = 0
elif ml_result["prediction"] in {"safe", "legitimate", "benign", "not_phishing", "ham"}:
    ml_component = 0   # a "safe" prediction never adds risk
else:
    ml_component = 35 * clamp(ml_result["confidence"], 0, 1)
```

Key properties:

- **The score is never simply equal to ML confidence.** Even a 100%-confident
  "phishing" prediction with zero rule-based findings caps out at 35/100
  (MEDIUM at most), because rule-based evidence carries the majority
  share of the score. This is intentional — an unexplainable ML score
  alone should never be presented to a user as a high-confidence verdict.
- **ML input is entirely optional.** `SecurityEngine.analyze()` works
  correctly with `ml_result=None` — the module does not require an ML
  model to function, since rule-based analysis alone is often enough to
  reach a reasonable verdict, and this keeps the module testable and
  independently deployable ahead of ML integration.
- **A "safe" ML prediction cannot increase the score** — it can only
  ever contribute 0, never subtract from rule-based findings either
  (rule-based evidence is not discounted just because a model
  disagrees; a human should review such conflicts).

## Threat classification

See `engine/threat_classifier.py`. A specific hard label like
`PHISHING` or `MALICIOUS_URL` requires either:
- risk level HIGH/CRITICAL, or
- evidence spanning at least
  `MIN_CATEGORIES_FOR_PHISHING_CLASSIFICATION` (currently 2) distinct
  finding categories.

Otherwise the result is classified generically as `SUSPICIOUS` (some
weak evidence) or `SAFE` (no material evidence) — the system avoids
naming a specific attack type when the evidence is too thin to support
that specific a claim.

## Why not just use ML confidence directly?

A model's confidence score, taken alone, is not explainable to an end
user ("why is this risky?") and can be wrong in ways that are hard to
audit. By requiring rule-based evidence to carry the majority of the
score, every SecureCheck AI verdict comes with a human-readable list of
*why* — the specific findings, their evidence, and recommendations —
rather than a bare number.

## Language calibration

The engine never asserts certainty. Explanations use phrasing like
*"exhibits multiple characteristics commonly associated with..."*
rather than *"this is definitely..."* — see
`engine/risk_engine.py::build_explanation`.
