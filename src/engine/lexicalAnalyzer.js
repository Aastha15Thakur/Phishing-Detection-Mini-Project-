import { queryAll } from '../db/database.js';

// Calculate Shannon entropy of string to detect random generated domains
function calculateEntropy(str) {
  const len = str.length;
  if (len === 0) return 0;
  const frequencies = {};
  for (let i = 0; i < len; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  let entropy = 0;
  for (const char in frequencies) {
    const p = frequencies[char] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Compute Levenshtein distance for typosquatting detection
function levenshteinDistance(a, b) {
  const matrix = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) matrix[i][0] = i;
  for (let j = 0; j <= b.length; j++) matrix[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        matrix[i][j - 1] + 1,
        matrix[i - 1][j - 1] + cost
      );
    }
  }
  return matrix[a.length][b.length];
}

const HIGH_RISK_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'cam',
  'monster', 'cfd', 'sbs', 'work', 'click', 'cc', 'buzz', 'fit', 'icu',
  'rest', 'surf', 'cyou', 'beauty', 'hair', 'icu', 'skin', 'best'
]);

const KNOWN_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 'is.gd', 't.co', 'rebrand.ly', 'cutt.ly',
  'ow.ly', 'buff.ly', 'goo.gl', 'tiny.cc', 'shorturl.at'
]);

export function analyzeLexical(urlString) {
  let urlObj;
  try {
    urlObj = new URL(urlString);
  } catch (err) {
    return {
      score: 100,
      indicators: [{ rule: 'INVALID_URL_SYNTAX', severity: 'CRITICAL', text: 'URL syntax is completely invalid or malformed.' }],
      domain: 'unknown',
      metrics: { isValid: false }
    };
  }

  const hostname = urlObj.hostname.toLowerCase();
  const fullUrl = urlObj.href;
  const indicators = [];
  let riskScore = 0;

  // 1. IP Address Hostname Detection
  const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
  const isIpAddress = ipRegex.test(hostname);
  if (isIpAddress) {
    riskScore += 40;
    indicators.push({
      rule: 'IP_HOST_ADDRESS',
      severity: 'HIGH',
      text: `Host is a raw IP address (${hostname}) instead of a registered domain name.`
    });
  }

  // 2. TLD Check
  const parts = hostname.split('.');
  const tld = parts.length > 1 ? parts[parts.length - 1] : '';
  if (HIGH_RISK_TLDS.has(tld)) {
    riskScore += 25;
    indicators.push({
      rule: 'HIGH_RISK_TLD',
      severity: 'MEDIUM',
      text: `Uses a high-risk Top-Level Domain (.${tld}) frequently abused in phishing attacks.`
    });
  }

  // 3. URL Shortener Detection
  if (KNOWN_SHORTENERS.has(hostname)) {
    riskScore += 20;
    indicators.push({
      rule: 'URL_SHORTENER',
      severity: 'MEDIUM',
      text: `Uses URL shortener (${hostname}) hiding the actual destination address.`
    });
  }

  // 4. Excessive Subdomains
  const mainDomainParts = parts.length >= 2 ? parts.slice(-2).join('.') : hostname;
  const subdomainCount = parts.length - 2;
  if (subdomainCount >= 3) {
    riskScore += 20;
    indicators.push({
      rule: 'EXCESSIVE_SUBDOMAINS',
      severity: 'MEDIUM',
      text: `Contains excessive subdomains (${subdomainCount} levels: "${hostname}").`
    });
  }

  // 5. Obfuscation `@` sign
  if (fullUrl.includes('@')) {
    riskScore += 35;
    indicators.push({
      rule: 'CREDENTIAL_OBFUSCATION_SYMBOL',
      severity: 'HIGH',
      text: 'Contains "@" symbol in URL, often used to mislead users about the real domain host.'
    });
  }

  // 6. Suspicious Hyphens in Domain
  if (parts.length >= 2) {
    const domainBody = parts[parts.length - 2];
    const hyphenCount = (domainBody.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      riskScore += 15;
      indicators.push({
        rule: 'MULTIPLE_HYPHENS',
        severity: 'LOW',
        text: `Domain contains multiple hyphens (${hyphenCount}), characteristic of spoofed domains.`
      });
    }
  }

  // 7. URL Length
  if (fullUrl.length > 100) {
    riskScore += 15;
    indicators.push({
      rule: 'EXCESSIVE_URL_LENGTH',
      severity: 'LOW',
      text: `Unusually long URL (${fullUrl.length} characters), typical of phishing redirection chains.`
    });
  }

  // 8. Entropy Analysis (Randomness of domain)
  const domainEntropy = calculateEntropy(hostname);
  if (domainEntropy > 3.85 && hostname.length > 12) {
    riskScore += 20;
    indicators.push({
      rule: 'HIGH_DOMAIN_ENTROPY',
      severity: 'MEDIUM',
      text: `Domain name has unusually high character randomness (Entropy: ${domainEntropy.toFixed(2)}), suggesting an automated algorithm generator.`
    });
  }

  // 9. Typosquatting / Brand Spoofing Check
  let brands = [];
  try {
    brands = queryAll('SELECT brand_name, legitimate_domain FROM brand_targets');
  } catch (e) {
    brands = [];
  }

  let spoofedBrand = null;

  for (const b of brands) {
    const legitDomain = b.legitimate_domain.toLowerCase();
    const legitBody = legitDomain.split('.')[0];
    const hostBody = mainDomainParts.split('.')[0];

    // If host contains brand keyword but is NOT the legitimate domain
    if (hostname !== legitDomain && !hostname.endsWith('.' + legitDomain)) {
      if (hostname.includes(legitBody) || hostname.includes(b.brand_name.toLowerCase().replace(/\s+/g, ''))) {
        spoofedBrand = b;
        riskScore += 45;
        indicators.push({
          rule: 'BRAND_IMPERSONATION_KEYWORD',
          severity: 'CRITICAL',
          text: `Target brand "${b.brand_name}" keyword detected in domain "${hostname}", but official domain is "${b.legitimate_domain}". High spoof probability!`
        });
        break;
      }

      // Levenshtein distance check for subtle misspellings (e.g., paypa1 vs paypal)
      const dist = levenshteinDistance(hostBody, legitBody);
      if (dist === 1 || dist === 2) {
        spoofedBrand = b;
        riskScore += 40;
        indicators.push({
          rule: 'TYPOSQUATTING_SIMILARITY',
          severity: 'CRITICAL',
          text: `Domain "${hostname}" is deceptively similar to brand "${b.brand_name}" (${b.legitimate_domain}). Distance edit score: ${dist}.`
        });
        break;
      }
    }
  }

  return {
    score: Math.min(100, riskScore),
    indicators,
    domain: hostname,
    metrics: {
      urlLength: fullUrl.length,
      isIpAddress,
      tld,
      subdomainCount: Math.max(0, subdomainCount),
      domainEntropy: parseFloat(domainEntropy.toFixed(2)),
      spoofedBrand: spoofedBrand ? spoofedBrand.brand_name : null
    }
  };
}
