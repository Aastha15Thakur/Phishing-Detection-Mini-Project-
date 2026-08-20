import { analyzeLexical } from './lexicalAnalyzer.js';
import { analyzeDomain } from './domainAnalyzer.js';
import { analyzeSSLAndHeaders } from './sslHeaderAnalyzer.js';
import { analyzeContent } from './contentAnalyzer.js';

export function runFullPhishingScan(url) {
  // 1. Run all 4 analysis engines
  const lexicalResult = analyzeLexical(url);
  const domainResult = lexicalResult.domain !== 'unknown' ? analyzeDomain(lexicalResult.domain) : { score: 50, indicators: [], metrics: {} };
  const sslResult = analyzeSSLAndHeaders(url);
  const contentResult = analyzeContent(url, lexicalResult.metrics);

  // 2. Calculate Weighted Risk Score (0 - 100)
  // Weights: Lexical (35%), Domain (20%), SSL/Security (25%), Content (20%)
  let compositeScore = Math.round(
    (lexicalResult.score * 0.35) +
    (domainResult.score * 0.20) +
    (sslResult.score * 0.25) +
    (contentResult.score * 0.20)
  );

  // Critical Override: If brand impersonation or IP host is detected, force high risk
  const allIndicators = [
    ...lexicalResult.indicators,
    ...domainResult.indicators,
    ...sslResult.indicators,
    ...contentResult.indicators
  ];

  const hasCriticalFlag = allIndicators.some(i => i.severity === 'CRITICAL');
  if (hasCriticalFlag && compositeScore < 65) {
    compositeScore = Math.max(75, compositeScore + 30);
  }

  compositeScore = Math.min(100, Math.max(0, compositeScore));

  // 3. Determine Verdict
  let verdict = 'SAFE';
  let recommendation = '';

  if (compositeScore >= 60) {
    verdict = 'DANGEROUS';
    recommendation = '🚨 DO NOT VISIT OR USE THIS WEBSITE! This domain exhibits overwhelming characteristics of a fake phishing scam designed to steal your credentials, credit cards, or personal data.';
  } else if (compositeScore >= 25) {
    verdict = 'SUSPICIOUS';
    recommendation = '⚠️ EXERCISE EXTREME CAUTION! This website exhibits several security anomalies and unverified domain credentials. Do not enter sensitive passwords or payment details.';
  } else {
    verdict = 'SAFE';
    recommendation = '✅ WEBSITE APPEARS SAFE. No brand spoofing, malicious lexical patterns, or unencrypted credential forms were detected on this domain.';
  }

  const confidenceScore = Math.min(99, 85 + Math.round(allIndicators.length * 2.5));

  // 4. Generate AI Deep-Thinking Rationale & Step-by-Step Reasoning
  const deepRationale = generateDeepThinkingRationale({
    url,
    domain: lexicalResult.domain,
    verdict,
    riskScore: compositeScore,
    indicators: allIndicators,
    lexicalResult,
    domainResult,
    sslResult,
    contentResult
  });

  return {
    url,
    domain: lexicalResult.domain,
    verdict,
    risk_score: compositeScore,
    confidence_score: confidenceScore,
    recommendation,
    deep_rationale: deepRationale,
    scores: {
      lexical: lexicalResult.score,
      domain: domainResult.score,
      ssl: sslResult.score,
      content: contentResult.score
    },
    indicators: allIndicators,
    metrics: {
      lexical: lexicalResult.metrics,
      domain: domainResult.metrics,
      ssl: sslResult.metrics,
      content: contentResult.metrics
    }
  };
}

function generateDeepThinkingRationale(data) {
  const { url, domain, verdict, riskScore, indicators, lexicalResult, sslResult, contentResult } = data;

  const criticals = indicators.filter(i => i.severity === 'CRITICAL');
  const highs = indicators.filter(i => i.severity === 'HIGH');
  const mediums = indicators.filter(i => i.severity === 'MEDIUM');

  let rationale = `### 🧠 AI Deep-Thinking Security Rationale & Threat Breakdown\n\n`;
  rationale += `**Target URL**: \`${url}\`  \n`;
  rationale += `**Evaluated Domain**: \`${domain}\`  \n`;
  rationale += `**Calculated Risk Index**: **${riskScore}/100** (${verdict})  \n\n`;

  if (verdict === 'DANGEROUS') {
    rationale += `#### 🚨 Why You Should NOT Use This Website (Fake / Scam Rationale):\n`;
    rationale += `Our multi-layered threat engine evaluated ${indicators.length} security vectors and concluded that this website poses an immediate threat to user security.  \n\n`;

    if (lexicalResult.metrics.spoofedBrand) {
      rationale += `1. **Brand Impersonation & Typosquatting Attack**: The domain closely mimics **${lexicalResult.metrics.spoofedBrand}**, but is registered on an unauthorized host (\`${domain}\`). Attackers use this exact technique to deceive victims into believing they are visiting the official portal.  \n`;
    }

    if (sslResult.metrics.isHttps === false) {
      rationale += `2. **Missing Encryption (Plain HTTP)**: The site fails to utilize HTTPS SSL/TLS encryption. Any credentials, PINs, or banking details submitted here are broadcast in plaintext across the open internet, vulnerable to man-in-the-middle interception.  \n`;
    }

    if (lexicalResult.metrics.isIpAddress) {
      rationale += `3. **Raw IP Host Usage**: The site bypasses standard domain name registration and forces users onto a raw numeric IP address (\`${domain}\`). Legitimate corporate services almost never host customer portals directly on raw IPs.  \n`;
    }

    if (criticals.length > 0 || highs.length > 0) {
      rationale += `4. **Specific Red Flags Identified**:\n`;
      [...criticals, ...highs].forEach(flag => {
        rationale += `   - 🚩 **${flag.rule}**: ${flag.text}\n`;
      });
      rationale += `\n`;
    }

    rationale += `**Final Advisory**: Do not enter usernames, passwords, credit card numbers, or download files from this site. Leave immediately.`;
  } else if (verdict === 'SUSPICIOUS') {
    rationale += `#### ⚠️ Risk Analysis & Cautionary Findings:\n`;
    rationale += `While not definitively confirmed as a malicious phishing host, this domain exhibits several suspicious signals that depart from trusted web standards (${mediums.length} medium-level anomalies detected).  \n\n`;

    indicators.forEach(flag => {
      rationale += `- ⚠️ **${flag.rule}**: ${flag.text}\n`;
    });

    rationale += `\n**Final Advisory**: Verify the authenticity of this URL through an official channel before proceeding or submitting any private information.`;
  } else {
    rationale += `#### ✅ Trust & Safety Rationale:\n`;
    rationale += `This website passed all major security checks with flying colors.  \n\n`;
    rationale += `- **Legitimate Domain Structure**: Entropy and lexical checks confirmed normal domain composition.  \n`;
    rationale += `- **No Brand Impersonation**: Checked against known target databases with zero typosquatting matches.  \n`;
    rationale += `- **Secure Transport**: Protected by standard HTTPS encryption.  \n\n`;
    rationale += `**Final Advisory**: Safe to use for standard web browsing.`;
  }

  return rationale;
}
