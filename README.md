# 🛡️ Phishing Detection Backend & Database System

A production-ready, fully structured **Phishing Detection System** powered by Node.js, Express, an embedded SQLite database, multi-factor heuristic engines, and an AI deep-thinking rationale engine.

Given any website URL, the system evaluates security metrics, brand typosquatting, TLD risk tiers, SSL transport encryption, and credential harvesting patterns to generate:
1. **Clear Recommendation** (`SAFE`, `SUSPICIOUS`, or `DANGEROUS`).
2. **Weighted Risk Index Score** (0 to 100).
3. **AI Deep-Thinking Rationale**: Step-by-step human-readable reasoning explaining **why** a website is a fake scam or safe to use.
4. **Detailed Indicators of Compromise (IOCs)** & statistical metric breakdown.

---

## 📁 Directory & File Structure

```
phishing-detection/
├── .env                       # Server environment configuration
├── package.json               # Dependencies & npm scripts
├── phishing_detector.db       # Embedded SQLite database (auto-created)
├── src/
│   ├── db/
│   │   └── database.js        # SQLite database connection, tables & seed data
│   ├── engine/
│   │   ├── lexicalAnalyzer.js # URL length, entropy, typosquatting against major brands
│   │   ├── domainAnalyzer.js  # TLD risk tiers, domain age & WHOIS heuristics
│   │   ├── sslHeaderAnalyzer.js# HTTPS protocol & SSL certificate checks
│   │   ├── contentAnalyzer.js # Phishing keywords & credential harvesting forms
│   │   └── deepThinkingEngine.js # Composite risk scorer & deep rationale synthesizer
│   ├── controllers/
│   │   └── scanController.js  # Request handlers for scan, history, stats, & report APIs
│   ├── routes/
│   │   └── apiRoutes.js       # Express REST API routes definition
│   └── server.js              # Express app server & static frontend host
└── public/
    ├── index.html             # Glassmorphic scanner dashboard UI
    ├── styles.css             # Dark modern design system styles
    └── app.js                 # Frontend interactive logic & API fetch layer
```

---

## ⚡ Quick Start & Execution

### 1. Install Dependencies
```bash
npm install
```

### 2. Start the Server
```bash
npm start
```
*The server starts at `http://localhost:5000` and automatically initializes the SQLite database.*

---

## 🗄️ Database Schema (`phishing_detector.db`)

### `scans` Table
Stores full audit trail and threat metrics for every scanned URL:
- `id` (INTEGER PRIMARY KEY AUTOINCREMENT)
- `url` (TEXT) - Full analyzed URL string
- `domain` (TEXT) - Extracted hostname
- `verdict` (TEXT) - `SAFE`, `SUSPICIOUS`, or `DANGEROUS`
- `risk_score` (INTEGER) - 0 to 100 overall score
- `confidence_score` (INTEGER) - Engine confidence level (0-99%)
- `recommendation` (TEXT) - Direct user advisory text
- `deep_rationale` (TEXT) - Step-by-step reasoning explaining why site is fake/safe
- `lexical_score` (INTEGER) - 0-100 score for URL structure & typosquatting
- `domain_score` (INTEGER) - 0-100 score for WHOIS & TLD risk
- `ssl_score` (INTEGER) - 0-100 score for transport security
- `content_score` (INTEGER) - 0-100 score for scam keywords
- `indicators_json` (TEXT) - Array of specific threat rules triggered
- `metrics_json` (TEXT) - Technical metrics
- `scanned_at` (DATETIME) - Timestamp

### `brand_targets` Table
Stores legitimate brand domains (PayPal, Google, Apple, Amazon, Chase, Netflix, Coinbase, etc.) used for typosquatting & brand spoofing detection.

### `user_reports` Table
Stores community feedback and false-positive flags submitted by users.

---

## 🔌 REST API Endpoints

### 1. Perform Real-Time URL Scan
- **Method**: `POST`
- **Endpoint**: `/api/scan`
- **Request Body**:
  ```json
  {
    "url": "http://paypal-security-update-fix.xyz/login.php"
  }
  ```
- **Response**:
  ```json
  {
    "success": true,
    "data": {
      "id": 1,
      "url": "http://paypal-security-update-fix.xyz/login.php",
      "domain": "paypal-security-update-fix.xyz",
      "verdict": "DANGEROUS",
      "risk_score": 88,
      "confidence_score": 96,
      "recommendation": "🚨 DO NOT VISIT THIS WEBSITE! This domain exhibits overwhelming characteristics of a fake phishing scam...",
      "deep_rationale": "### 🧠 AI Deep-Thinking Security Rationale...\n1. Brand Impersonation: Mimics PayPal...",
      "scores": {
        "lexical": 85,
        "domain": 70,
        "ssl": 90,
        "content": 80
      },
      "indicators": [
        {
          "rule": "BRAND_IMPERSONATION_KEYWORD",
          "severity": "CRITICAL",
          "text": "Target brand 'PayPal' keyword detected in domain..."
        }
      ]
    }
  }
  ```

### 2. Get Scan Logs & History
- **Method**: `GET`
- **Endpoint**: `/api/scans?page=1&limit=20&verdict=DANGEROUS`

### 3. Get Single Scan Details
- **Method**: `GET`
- **Endpoint**: `/api/scans/:id`

### 4. Platform Statistics
- **Method**: `GET`
- **Endpoint**: `/api/stats`

### 5. Submit User Feedback / Report
- **Method**: `POST`
- **Endpoint**: `/api/report`
- **Request Body**:
  ```json
  {
    "scan_id": 1,
    "reported_url": "http://paypal-security-update-fix.xyz/login.php",
    "user_verdict": "DANGEROUS",
    "comment": "Confirmed fake login form targeting PayPal credentials."
  }
  ```

---

## 🧠 Threat Detection Engine Mechanics

1. **Lexical Analyzer**: Computes Shannon character entropy, detects raw IP addresses as hostnames, flags excessive subdomains, checks URL shorteners, and performs Levenshtein distance matching against top brands.
2. **Domain & WHOIS Analyzer**: TLD risk categorization (`.xyz`, `.top`, `.zip`, `.mov`, `.cam`, `.monster`), numeric domain detection, domain age heuristics.
3. **SSL/TLS & Header Inspector**: Validates HTTPS protocol enforcement, SSL certificate presence, and HSTS security header compliance.
4. **Content & Impersonation Inspector**: Scans path for credential harvesting endpoints (`/login.php`, `/auth/verify`) and high-risk scam keyphrases ("account suspended", "claim prize", "lottery winner").
5. **AI Deep-Thinking Synthesizer**: Blends all 4 layers into a composite 0-100 risk score and writes a detailed step-by-step technical explanation of **why** the site is fake or safe.
