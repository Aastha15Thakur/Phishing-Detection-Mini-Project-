"""
SecureCheck AI - Cybersecurity / Security-Engineering Package
================================================================
Defensive, passive-analysis-only security engine for detecting
phishing emails, malicious URLs, fake internships, and fraudulent job
listings. Independent of any frontend, backend, or ML-training code -
see INTEGRATION.md for how other teammates should consume this module.

Public API:
    from cybersecurity import SecurityEngine
    result = SecurityEngine.analyze(input_data, ml_result=None)
"""
from cybersecurity.engine.security_engine import SecurityEngine

__all__ = ["SecurityEngine"]
__version__ = "1.0.0"
