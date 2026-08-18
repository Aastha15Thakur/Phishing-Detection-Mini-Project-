const PHISHING_KEYWORDS = [
  { keyword: 'account suspended', weight: 25, severity: 'HIGH' },
  { keyword: 'verify password', weight: 30, severity: 'CRITICAL' },
  { keyword: 'unauthorized login', weight: 25, severity: 'HIGH' },
  { keyword: 'claim your prize', weight: 35, severity: 'CRITICAL' },
  { keyword: 'lottery winner', weight: 35, severity: 'CRITICAL' },
  { keyword: 'crypto gift', weight: 30, severity: 'HIGH' },
  { keyword: 'security update required', weight: 25, severity: 'HIGH' },
  { keyword: 'update payment details', weight: 30, severity: 'CRITICAL' },
  { keyword: 'verify your identity', weight: 25, severity: 'HIGH' },
  { keyword: 'account limited', weight: 20, severity: 'MEDIUM' },
  { keyword: 'urgent action required', weight: 25, severity: 'HIGH' },
  { keyword: 'wallet connection required', weight: 30, severity: 'CRITICAL' }
];

export function analyzeContent(urlString, lexicalMetrics = {}) {
  const indicators = [];
  let riskScore = 0;
  const lowerUrl = urlString.toLowerCase();

  // Check URL path/query for credential harvesting keywords
  const matchedKeywords = [];
  for (const item of PHISHING_KEYWORDS) {
    if (lowerUrl.includes(item.keyword.replace(/\s+/g, '')) || lowerUrl.includes(item.keyword.replace(/\s+/g, '-')) || lowerUrl.includes(encodeURIComponent(item.keyword))) {
      matchedKeywords.push(item.keyword);
      riskScore += item.weight;
      indicators.push({
        rule: `PHISHING_KEYWORD_${item.keyword.toUpperCase().replace(/\s+/g, '_')}`,
        severity: item.severity,
        text: `URL path contains high-risk phishing trigger keyword: "${item.keyword}".`
      });
    }
  }

  // Check for common phishing URL paths e.g. /login.php, /auth/verify, /update-bank, /secure-login
  const suspiciousPaths = ['/login', '/signin', '/auth', '/verify', '/webmail', '/wallet', '/account', '/bank', '/checkout'];
  const hasSuspiciousPath = suspiciousPaths.some(p => lowerUrl.includes(p));

  if (hasSuspiciousPath && lexicalMetrics.spoofedBrand) {
    riskScore += 35;
    indicators.push({
      rule: 'BRAND_LOGIN_HARVESTING_PATH',
      severity: 'CRITICAL',
      text: `Path contains authentication endpoints on an unauthorized domain imitating "${lexicalMetrics.spoofedBrand}". Active Credential Harvesting Scam detected!`
    });
  }

  return {
    score: Math.min(100, riskScore),
    indicators,
    metrics: {
      matchedKeywords,
      hasSuspiciousPath
    }
  };
}
