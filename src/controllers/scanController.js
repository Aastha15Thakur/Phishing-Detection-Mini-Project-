import { queryAll, queryOne, executeRun } from '../db/database.js';
import { runFullPhishingScan } from '../engine/deepThinkingEngine.js';
import { unpackRedirectChain } from '../engine/redirectUnpacker.js';

export async function scanUrl(req, res) {
  try {
    const { url } = req.body;

    if (!url || typeof url !== 'string') {
      return res.status(400).json({ error: 'URL field is required and must be a valid string.' });
    }

    let formattedUrl = url.trim();
    if (!formattedUrl.startsWith('http://') && !formattedUrl.startsWith('https://')) {
      formattedUrl = 'https://' + formattedUrl;
    }

    console.log(`[ScanController] Initiating real-time phishing scan for: ${formattedUrl}`);

    // Run multi-layered deep thinking detection engine
    // 🔗 Step 1: Unpack the complete redirect chain
const redirectResult = await unpackRedirectChain(formattedUrl, 10);

console.log(
    `[ScanController] Redirect analysis: ${redirectResult.redirectCount} hop(s)`
);

console.log(
    `[ScanController] Final destination: ${redirectResult.finalUrl}`
);

// 🎯 Analyze the FINAL destination instead of only the original URL
const scanTargetUrl = redirectResult.finalUrl || formattedUrl;

const scanResult = runFullPhishingScan(scanTargetUrl);

// Preserve the original URL
scanResult.original_url = formattedUrl;

// Save redirect analysis with the scan result
scanResult.redirect_analysis = {
    redirectCount: redirectResult.redirectCount,
    finalUrl: redirectResult.finalUrl,
    domainChangeCount: redirectResult.domainChangeCount,
    containsShortener: redirectResult.containsShortener,
    hasLoop: redirectResult.hasLoop,
    riskScorePenalty: redirectResult.riskScorePenalty,
    indicators: redirectResult.indicators,
    chain: redirectResult.chain
};

    // Save scan result to SQLite Database
    const insertSql = `
      INSERT INTO scans (
        url, domain, verdict, risk_score, confidence_score, recommendation,
        deep_rationale, lexical_score, domain_score, ssl_score, content_score,
        indicators_json, metrics_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `;

    const { lastInsertRowid } = executeRun(insertSql, [
      scanResult.url,
      scanResult.domain,
      scanResult.verdict,
      scanResult.risk_score,
      scanResult.confidence_score,
      scanResult.recommendation,
      scanResult.deep_rationale,
      scanResult.scores.lexical,
      scanResult.scores.domain,
      scanResult.scores.ssl,
      scanResult.scores.content,
      JSON.stringify(scanResult.indicators),
      JSON.stringify(scanResult.metrics)
    ]);

    scanResult.id = lastInsertRowid;

    return res.status(200).json({
      success: true,
      message: 'Url analysis completed successfully',
      data: scanResult
    });
  } catch (err) {
    console.error('[ScanController] Error performing scan:', err);
    return res.status(500).json({ error: 'An unexpected internal error occurred while scanning URL.', details: err.message });
  }
}

export async function getScanHistory(req, res) {
  try {
    const limit = parseInt(req.query.limit) || 20;
    const page = parseInt(req.query.page) || 1;
    const offset = (page - 1) * limit;
    const verdictFilter = req.query.verdict ? req.query.verdict.toUpperCase() : null;

    let query = 'SELECT * FROM scans';
    const params = [];

    if (verdictFilter && ['SAFE', 'SUSPICIOUS', 'DANGEROUS'].includes(verdictFilter)) {
      query += ' WHERE verdict = ?';
      params.push(verdictFilter);
    }

    query += ' ORDER BY id DESC LIMIT ? OFFSET ?';
    params.push(limit, offset);

    const rows = queryAll(query, params);

    const formattedRows = rows.map(r => ({
      ...r,
      indicators: JSON.parse(r.indicators_json),
      metrics: JSON.parse(r.metrics_json)
    }));

    const totalCountRow = verdictFilter
      ? queryOne('SELECT COUNT(*) as count FROM scans WHERE verdict = ?', [verdictFilter])
      : queryOne('SELECT COUNT(*) as count FROM scans');

    return res.status(200).json({
      success: true,
      page,
      limit,
      total: totalCountRow ? totalCountRow.count : 0,
      data: formattedRows
    });
  } catch (err) {
    console.error('[ScanController] Error fetching scan history:', err);
    return res.status(500).json({ error: 'Failed to fetch scan history', details: err.message });
  }
}

export function getScanById(req, res) {
  try {
    const scanId = req.params.id;
    const row = queryOne('SELECT * FROM scans WHERE id = ?', [scanId]);

    if (!row) {
      return res.status(404).json({ error: `Scan report with ID ${scanId} was not found.` });
    }

    return res.status(200).json({
      success: true,
      data: {
        ...row,
        indicators: JSON.parse(row.indicators_json),
        metrics: JSON.parse(row.metrics_json)
      }
    });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to fetch scan report', details: err.message });
  }
}

export function getStats(req, res) {
  try {
    const totalRow = queryOne('SELECT COUNT(*) as count FROM scans');
    const dangerousRow = queryOne("SELECT COUNT(*) as count FROM scans WHERE verdict = 'DANGEROUS'");
    const suspiciousRow = queryOne("SELECT COUNT(*) as count FROM scans WHERE verdict = 'SUSPICIOUS'");
    const safeRow = queryOne("SELECT COUNT(*) as count FROM scans WHERE verdict = 'SAFE'");
    const avgRow = queryOne('SELECT AVG(risk_score) as avg FROM scans');

    const totalScans = totalRow ? totalRow.count : 0;
    const dangerousCount = dangerousRow ? dangerousRow.count : 0;
    const suspiciousCount = suspiciousRow ? suspiciousRow.count : 0;
    const safeCount = safeRow ? safeRow.count : 0;
    const avgRiskScore = avgRow && avgRow.avg ? avgRow.avg : 0;

    const recentScans = queryAll('SELECT id, url, domain, verdict, risk_score, scanned_at FROM scans ORDER BY id DESC LIMIT 5');

    return res.status(200).json({
      success: true,
      stats: {
        totalScans,
        dangerousCount,
        suspiciousCount,
        safeCount,
        avgRiskScore: Math.round(avgRiskScore),
        threatPercentage: totalScans > 0 ? Math.round(((dangerousCount + suspiciousCount) / totalScans) * 100) : 0
      },
      recentScans
    });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to fetch platform stats', details: err.message });
  }
}

export function reportUrl(req, res) {
  try {
    const { scan_id, reported_url, user_verdict, comment } = req.body;

    if (!reported_url || !user_verdict) {
      return res.status(400).json({ error: 'reported_url and user_verdict are required fields.' });
    }

    const { lastInsertRowid } = executeRun(
      'INSERT INTO user_reports (scan_id, reported_url, user_verdict, comment) VALUES (?, ?, ?, ?)',
      [scan_id || null, reported_url, user_verdict, comment || '']
    );

    return res.status(201).json({
      success: true,
      message: 'Community threat report submitted successfully.',
      reportId: lastInsertRowid
    });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to submit report', details: err.message });
  }
}

export function getBrands(req, res) {
  try {
    const brands = queryAll('SELECT * FROM brand_targets ORDER BY brand_name ASC');
    return res.status(200).json({ success: true, count: brands.length, data: brands });
  } catch (err) {
    return res.status(500).json({ error: 'Failed to fetch brand targets', details: err.message });
  }
}
