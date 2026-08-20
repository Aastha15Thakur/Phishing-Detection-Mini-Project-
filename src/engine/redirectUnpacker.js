import http from 'http';
import https from 'https';

/**
 * Unpacks a URL redirect chain step-by-step up to maxHops.
 * Captures HTTP status codes (301, 302, 303, 307, 308) and Location headers.
 * 
 * @param {string} initialUrl - The input URL to trace
 * @param {number} maxHops - Maximum redirect limit (default: 10)
 * @returns {Promise<Object>} Unpacked redirect chain data
 */
export async function unpackRedirectChain(initialUrl, maxHops = 10) {
  const chain = [];
  let currentUrl = initialUrl;
  let hopCount = 0;
  let hasLoop = false;
  const visitedUrls = new Set();

  const knownShorteners = new Set([
    'bit.ly', 'tinyurl.com', 'is.gd', 't.co', 'rebrand.ly', 'cutt.ly',
    'ow.ly', 'buff.ly', 'goo.gl', 'tiny.cc', 'shorturl.at', 'rb.gy'
  ]);

  let containsShortener = false;

  while (hopCount < maxHops) {
    if (visitedUrls.has(currentUrl)) {
      hasLoop = true;
      break;
    }
    visitedUrls.add(currentUrl);

    let parsedUrl;
    try {
      parsedUrl = new URL(currentUrl);
    } catch (e) {
      break;
    }

    if (knownShorteners.has(parsedUrl.hostname.toLowerCase())) {
      containsShortener = true;
    }

    try {
      const hopInfo = await getSingleHopInfo(currentUrl);
      chain.push({
        hop: hopCount,
        url: currentUrl,
        domain: parsedUrl.hostname,
        statusCode: hopInfo.statusCode,
        statusText: hopInfo.statusText,
        location: hopInfo.location
      });

      // If status is redirect (301, 302, 303, 307, 308) and has Location header
      if ([301, 302, 303, 307, 308].includes(hopInfo.statusCode) && hopInfo.location) {
        let nextUrl = hopInfo.location;
        // Resolve relative redirects e.g. /login -> https://example.com/login
        if (nextUrl.startsWith('/')) {
          nextUrl = `${parsedUrl.protocol}//${parsedUrl.host}${nextUrl}`;
        } else if (!nextUrl.startsWith('http://') && !nextUrl.startsWith('https://')) {
          nextUrl = `${parsedUrl.protocol}//${nextUrl}`;
        }

        currentUrl = nextUrl;
        hopCount++;
      } else {
        // Reached final destination (200, 404, 403, etc.)
        break;
      }
    } catch (err) {
      // Network failure or connection refused
      chain.push({
        hop: hopCount,
        url: currentUrl,
        domain: parsedUrl.hostname,
        statusCode: 0,
        statusText: 'UNREACHABLE / CONNECTION REFUSED',
        location: null
      });
      break;
    }
  }

  const finalUrl = chain.length > 0 ? chain[chain.length - 1].url : initialUrl;

  // Calculate unique domain changes across redirect chain
  const uniqueDomains = new Set(chain.map(c => c.domain));
  const domainChangeCount = Math.max(0, uniqueDomains.size - 1);

  // Generate indicators
  const indicators = [];
  let riskScorePenalty = 0;

  if (hopCount >= 3) {
    riskScorePenalty += 25;
    indicators.push({
      rule: 'EXCESSIVE_REDIRECT_CHAIN',
      severity: 'HIGH',
      text: `URL passes through ${hopCount} redirect hops, a tactic frequently used to bypass basic automated scanners.`
    });
  } else if (hopCount >= 1) {
    riskScorePenalty += 10;
    indicators.push({
      rule: 'URL_REDIRECT_DETECTED',
      severity: 'MEDIUM',
      text: `URL redirects to a different target location (${hopCount} hop(s)).`
    });
  }

  if (domainChangeCount >= 2) {
    riskScorePenalty += 20;
    indicators.push({
      rule: 'CROSS_DOMAIN_REDIRECT_CHAIN',
      severity: 'HIGH',
      text: `Redirect chain crosses ${uniqueDomains.size} different domain names, masking the true origin.`
    });
  }

  if (containsShortener) {
    riskScorePenalty += 15;
    indicators.push({
      rule: 'URL_SHORTENER_CLOAKING',
      severity: 'MEDIUM',
      text: 'URL utilizes a shortening service (e.g. bit.ly, t.co) to obscure the ultimate landing page.'
    });
  }

  if (hasLoop) {
    riskScorePenalty += 30;
    indicators.push({
      rule: 'REDIRECT_LOOP_DETECTED',
      severity: 'HIGH',
      text: 'Infinite redirect loop detected. Common in scanner evasion techniques.'
    });
  }

  return {
    initialUrl,
    finalUrl,
    redirectCount: hopCount,
    domainChangeCount,
    containsShortener,
    hasLoop,
    riskScorePenalty,
    indicators,
    chain
  };
}

function getSingleHopInfo(targetUrl) {
  return new Promise((resolve, reject) => {
    let urlObj;
    try {
      urlObj = new URL(targetUrl);
    } catch (e) {
      return reject(e);
    }

    const lib = urlObj.protocol === 'https:' ? https : http;
    const reqOptions = {
      method: 'HEAD', // Use HEAD request for fast header inspection without downloading body
      hostname: urlObj.hostname,
      port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
      path: urlObj.pathname + urlObj.search,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)  PhishGuard AI — Threat Detection API -Scanner/2.0'
      },
      timeout: 4000
    };

    const req = lib.request(reqOptions, (res) => {
      resolve({
        statusCode: res.statusCode,
        statusText: res.statusMessage || `HTTP ${res.statusCode}`,
        location: res.headers.location || null
      });
    });

    req.on('timeout', () => {
      req.destroy();
      resolve({ statusCode: 408, statusText: 'TIMEOUT', location: null });
    });

    req.on('error', (err) => {
      // Fallback to GET request if server rejects HEAD method
      const getReq = lib.get(targetUrl, { headers: reqOptions.headers, timeout: 4000 }, (res) => {
        resolve({
          statusCode: res.statusCode,
          statusText: res.statusMessage || `HTTP ${res.statusCode}`,
          location: res.headers.location || null
        });
      });
      getReq.on('error', () => reject(err));
      getReq.on('timeout', () => {
        getReq.destroy();
        resolve({ statusCode: 408, statusText: 'TIMEOUT', location: null });
      });
    });

    req.end();
  });
}
