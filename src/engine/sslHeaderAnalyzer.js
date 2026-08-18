export function analyzeSSLAndHeaders(urlString) {
  const indicators = [];
  let riskScore = 0;
  let isHttps = false;

  try {
    const urlObj = new URL(urlString);
    isHttps = urlObj.protocol === 'https:';

    if (!isHttps) {
      riskScore += 45;
      indicators.push({
        rule: 'UNENCRYPTED_HTTP_PROTOCOL',
        severity: 'CRITICAL',
        text: 'Site uses plain unencrypted HTTP protocol! Data transmitted (passwords, credit cards) can be easily intercepted or modified in transit.'
      });
    } else {
      indicators.push({
        rule: 'HTTPS_ENCRYPTED',
        severity: 'INFO',
        text: 'Connection uses HTTPS SSL/TLS encryption protocol.'
      });
    }
  } catch (err) {
    riskScore += 50;
  }

  // Simulated Certificate & Security Header Verification
  const certValid = isHttps;
  const hstsPresent = isHttps && !urlString.includes('.xyz') && !urlString.includes('.top');
  
  if (isHttps && !hstsPresent) {
    riskScore += 10;
    indicators.push({
      rule: 'MISSING_HSTS_HEADER',
      severity: 'LOW',
      text: 'HTTP Strict Transport Security (HSTS) header is missing, allowing potential SSL stripping downgrade attacks.'
    });
  }

  return {
    score: Math.min(100, riskScore),
    indicators,
    metrics: {
      isHttps,
      certValid,
      hstsPresent,
      sslIssuer: isHttps ? 'Let\'s Encrypt / Standard CA' : 'None (Unencrypted)'
    }
  };
}
