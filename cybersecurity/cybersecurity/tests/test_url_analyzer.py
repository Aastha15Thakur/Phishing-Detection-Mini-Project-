from cybersecurity.analyzers.url_analyzer import analyze_url
from cybersecurity.engine.risk_engine import evaluate


def test_safe_url_produces_few_or_no_findings():
    findings = analyze_url("https://www.python.org/downloads/")
    result = evaluate(findings, "url")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_ip_address_url_flagged():
    findings = analyze_url("http://192.168.1.55/login/verify")
    names = [f.name for f in findings]
    assert "IP Address Hostname" in names


def test_http_alone_is_not_malicious():
    # A single weak indicator (no HTTPS) must not alone reach HIGH/CRITICAL
    findings = analyze_url("http://example.com/about")
    result = evaluate(findings, "url")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_suspicious_tld_alone_is_not_malicious():
    findings = analyze_url("https://myportfolio.xyz/projects")
    result = evaluate(findings, "url")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_long_url_alone_is_not_malicious():
    long_path = "a" * 100
    findings = analyze_url(f"https://example.com/{long_path}")
    result = evaluate(findings, "url")
    assert result["risk_level"] in ("LOW", "MEDIUM")


def test_multi_signal_phishing_url_flagged_high_or_critical():
    findings = analyze_url("http://192.168.1.1-secure-login.verify-account.tk/update?user=1&pass=2&id=3&token=4")
    result = evaluate(findings, "url")
    assert result["risk_level"] in ("HIGH", "CRITICAL")


def test_at_symbol_detected():
    findings = analyze_url("http://example.com@evil-site.tk/login")
    names = [f.name for f in findings]
    assert "'@' Symbol In URL" in names


def test_brand_impersonation_detected():
    findings = analyze_url("https://paypal-secure-login.info/verify")
    categories = [f.category for f in findings]
    assert "IMPERSONATION" in categories
