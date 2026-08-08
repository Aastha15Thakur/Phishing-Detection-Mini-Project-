"""
security_result.py
====================
Core data structures shared across the entire cybersecurity package.
Kept dependency-free (stdlib only) so this module stays independent of
any web framework, database, or ML library choices made by teammates.
"""
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import List, Optional, Dict, Any
import itertools

_id_counter = itertools.count(1)


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatCategory(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    PHISHING = "PHISHING"
    MALICIOUS_URL = "MALICIOUS_URL"
    SOCIAL_ENGINEERING = "SOCIAL_ENGINEERING"
    CREDENTIAL_HARVESTING = "CREDENTIAL_HARVESTING"
    FINANCIAL_FRAUD = "FINANCIAL_FRAUD"
    IMPERSONATION = "IMPERSONATION"
    FAKE_INTERNSHIP = "FAKE_INTERNSHIP"
    FAKE_JOB = "FAKE_JOB"
    FAKE_JOB_PORTAL = "FAKE_JOB_PORTAL"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class Finding:
    """
    A single, explainable security finding produced by an analyzer or
    detector. This is the atomic unit the risk engine consumes.
    """
    category: str                     # e.g. "CREDENTIAL_HARVESTING"
    name: str                         # e.g. "Password Request"
    severity: str                     # Severity value
    description: str
    evidence: str
    score: int                        # raw score contribution (pre-fusion, 0-100 scale)
    recommendation: str
    id: str = field(default_factory=lambda: f"FIND-{next(_id_counter):04d}")

    def __post_init__(self):
        # Normalize Severity/ThreatCategory enum members (if passed) down
        # to their plain string value, so severity/category are always
        # plain strings regardless of whether a caller passed an enum
        # member or a literal string like "HIGH".
        if hasattr(self.severity, "value"):
            self.severity = self.severity.value
        if hasattr(self.category, "value"):
            self.category = self.category.value

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Technique:
    """A detected social-engineering technique."""
    name: str
    severity: str
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MLResult:
    """Optional ML teammate output, consumed (not produced) by this package."""
    prediction: str            # e.g. "phishing" / "safe" / "fraud"
    confidence: float          # 0.0 - 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {"prediction": self.prediction, "confidence": self.confidence}


@dataclass
class SecurityResult:
    """Final unified output of the SecurityEngine."""
    risk_score: int
    risk_level: str
    threat_categories: List[str]
    findings: List[Dict[str, Any]]
    explanation: List[str]
    recommendations: List[str]
    ml_result: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "threat_categories": self.threat_categories,
            "findings": self.findings,
            "explanation": self.explanation,
            "recommendations": self.recommendations,
            "ml_result": self.ml_result,
        }
