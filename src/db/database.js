import initSqlJs from 'sql.js';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const dbPath = process.env.DB_PATH || path.join(__dirname, '../../phishing_detector.db');

let db = null;

function saveDatabase() {
  if (!db) return;
  try {
    const data = db.export();
    const buffer = Buffer.from(data);
    fs.writeFileSync(dbPath, buffer);
  } catch (err) {
    console.error('[Database] Error saving SQLite database to file:', err);
  }
}

export async function initDatabase() {
  console.log(`[Database] Initializing SQLite WASM database...`);
  const SQL = await initSqlJs();

  if (fs.existsSync(dbPath)) {
    console.log(`[Database] Loading existing database file from: ${dbPath}`);
    const fileBuffer = fs.readFileSync(dbPath);
    db = new SQL.Database(fileBuffer);
  } else {
    console.log(`[Database] Creating new SQLite database at: ${dbPath}`);
    db = new SQL.Database();
  }

  // Create scans table
  db.run(`
    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      url TEXT NOT NULL,
      domain TEXT NOT NULL,
      verdict TEXT NOT NULL CHECK(verdict IN ('SAFE', 'SUSPICIOUS', 'DANGEROUS')),
      risk_score INTEGER NOT NULL,
      confidence_score INTEGER NOT NULL,
      recommendation TEXT NOT NULL,
      deep_rationale TEXT NOT NULL,
      lexical_score INTEGER NOT NULL,
      domain_score INTEGER NOT NULL,
      ssl_score INTEGER NOT NULL,
      content_score INTEGER NOT NULL,
      indicators_json TEXT NOT NULL,
      metrics_json TEXT NOT NULL,
      scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Create brand_targets table
  db.run(`
    CREATE TABLE IF NOT EXISTS brand_targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      brand_name TEXT NOT NULL UNIQUE,
      legitimate_domain TEXT NOT NULL,
      category TEXT NOT NULL
    );
  `);

  // Create user_reports table
  db.run(`
    CREATE TABLE IF NOT EXISTS user_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER,
      reported_url TEXT NOT NULL,
      user_verdict TEXT NOT NULL CHECK(user_verdict IN ('SAFE', 'SUSPICIOUS', 'DANGEROUS')),
      comment TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Seed default brand targets if empty
  const res = db.exec('SELECT COUNT(*) as count FROM brand_targets');
  const count = res[0] && res[0].values[0] ? res[0].values[0][0] : 0;

  if (count === 0) {
    const defaultBrands = [
      ['PayPal', 'paypal.com', 'Financial & Payments'],
      ['Google', 'google.com', 'Tech & Web Portal'],
      ['Apple', 'apple.com', 'Tech & Devices'],
      ['Amazon', 'amazon.com', 'E-Commerce'],
      ['Microsoft', 'microsoft.com', 'Tech & Cloud'],
      ['Netflix', 'netflix.com', 'Streaming'],
      ['Bank of America', 'bankofamerica.com', 'Banking'],
      ['Chase', 'chase.com', 'Banking'],
      ['Coinbase', 'coinbase.com', 'Crypto Exchange'],
      ['Binance', 'binance.com', 'Crypto Exchange'],
      ['Meta / Facebook', 'facebook.com', 'Social Media'],
      ['Instagram', 'instagram.com', 'Social Media'],
      ['Steam', 'steamcommunity.com', 'Gaming'],
      ['eBay', 'ebay.com', 'E-Commerce'],
      ['Wells Fargo', 'wellsfargo.com', 'Banking'],
      ['Twitter / X', 'x.com', 'Social Media'],
      ['LinkedIn', 'linkedin.com', 'Professional Network'],
      ['Dropbox', 'dropbox.com', 'Cloud Storage']
    ];

    const stmt = db.prepare('INSERT INTO brand_targets (brand_name, legitimate_domain, category) VALUES (?, ?, ?)');
    for (const b of defaultBrands) {
      stmt.run(b);
    }
    stmt.free();
    console.log('[Database] Seeded 18 major brand targets for typosquatting defense.');
  }

  saveDatabase();
  console.log('[Database] SQLite database initialized successfully.');
  return db;
}

export function getDb() {
  if (!db) {
    throw new Error('Database not initialized. Call initDatabase() first.');
  }
  return db;
}

export function queryAll(sql, params = []) {
  const statement = getDb().prepare(sql);
  statement.bind(params);
  const results = [];
  while (statement.step()) {
    results.push(statement.getAsObject());
  }
  statement.free();
  return results;
}

export function queryOne(sql, params = []) {
  const rows = queryAll(sql, params);
  return rows.length > 0 ? rows[0] : null;
}

export function executeRun(sql, params = []) {
  const statement = getDb().prepare(sql);
  statement.run(params);
  statement.free();

  const lastIdRes = getDb().exec('SELECT last_insert_rowid() as id');
  const lastInsertRowid = lastIdRes[0] ? lastIdRes[0].values[0][0] : null;

  saveDatabase();
  return { lastInsertRowid };
}

export default {
  initDatabase,
  getDb,
  queryAll,
  queryOne,
  executeRun,
  saveDatabase
};
