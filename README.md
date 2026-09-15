# 🛡️ ScamShield — AI-Powered Phishing, Job & Email Scam Detection Platform

ScamShield is a security platform that analyzes suspicious URLs, emails, and job/internship offers to detect phishing and credential-theft attempts — **before** users become victims.

Unlike traditional scanners that only check the link you give them, ScamShield investigates **where that link actually takes you**. It follows the complete redirect chain, examines the final webpage, and explains the risk in plain language.

> "We don't just scan a URL — we investigate its entire journey, from the original link to the final page, and explain whether it's trying to steal your credentials, money, or personal information."

---

## 📌 Problem Statement

Attackers rarely link directly to a malicious page anymore. Instead, they hide it behind a chain like:

```
Short URL → Tracking URL → Redirect Service → Another Redirect → Fake Login Page
```

For example, a student receives:

> "Congratulations! You are selected for an Amazon Internship. Apply Now!"
> `https://short-url.com/abc123`

The link looks harmless, but internally it hops through several domains before landing on a fake login page that asks for email, password, OTP, or payment details.

**Traditional URL scanners check only the first link and stop there — missing the real destination.**

---

## 🎯 Objective

Build an AI-powered, multi-layer scam detection platform that:

- Traces the **complete redirect chain** to the real final destination
- Analyzes the final webpage for **credential-theft indicators**
- Detects **fake job/internship offers** (fee requests, urgency language, brand impersonation)
- Analyzes suspicious **emails**, not just standalone links
- Combines **rule-based checks + ML classification** into a single risk score
- Explains every verdict in **plain language**, not just "Safe / Unsafe"

---

## ✨ Key Features

| Feature | Description |
|---|---|
| 🔗 Multi-Hop Redirect Unpacker | Follows every 301/302/307 redirect hop until the true final destination is found |
| 🎯 Final Destination Analysis | Investigates the page the user actually lands on, not just the entry link |
| 🔐 Credential-Theft Detection | Flags login forms, password fields, and brand impersonation on the destination page |
| 🎓 Job & Internship Scam Detection | Detects fee requests, urgency language, and unverified offers targeting students/job seekers |
| 📧 Email Scam Detection | Extracts URLs, redirect chains, and scam keywords from pasted email content |
| 🤖 ML + Rule-Based Risk Engine | Combines a trained classifier with explicit rules for a robust risk score |
| 💬 Explainable Results | Shows *why* something is risky (e.g., "4 redirects detected," "brand impersonation") with clear recommendations |
| 📊 Visual Dashboard | Displays the full redirect timeline, risk score, and scan history |
| 🛡️ Safe-by-Design Scanner | SSRF protection, redirect-loop detection, sandboxed rendering, rate limiting — since the tool inspects attacker-controlled URLs |

---

## 🏗️ System Architecture

```
User (URL / Email / Job Offer)
        ↓
   React Frontend
        ↓
   FastAPI Backend
        ↓
  Input / Email Parser
        ↓
  Redirect Analyzer (hop-by-hop tracking)
        ↓
  Final Destination Detection
        ↓
 URL Scan · Domain Scan · Page Scan
        ↓
    Feature Extraction
        ↓
  ML Model  +  Rule Engine
        ↓
      Risk Engine
        ↓
   Risk Score + Explanation
        ↓
  PostgreSQL  →  React Dashboard
```

---

## 🧰 Tech Stack

**Frontend**
- React.js, Tailwind CSS
- Chart.js / Recharts (risk visualization, redirect timeline)

**Backend**
- Python, FastAPI

**Database**
- PostgreSQL

**Security / URL Analysis**
- httpx, BeautifulSoup, Playwright (sandboxed)
- DNS / WHOIS lookups, threat-intelligence APIs

**Machine Learning**
- Pandas, Scikit-learn, XGBoost

**Dev & Deployment**
- Git / GitHub, VS Code, Docker

---

## 🗄️ Database Design (high level)

| Table | Purpose |
|---|---|
| `users` | User accounts |
| `scans` | Each scan request — original URL, final URL, risk score, verdict |
| `redirect_hops` | Every redirect hop for a scan (hop number, URL, status code) |
| `findings` | Individual risk indicators per scan (category, severity, description) |

---

## 👥 Team & Work Distribution

| Member | Role | Responsibilities |
|---|---|---|
| **Kashish** | Backend Development | FastAPI structure & REST endpoints, redirect-chain analyzer (hop tracking, loop detection), integrating ML + rule engine into one risk API |
| **Aastha** | ML Model | Dataset collection & feature engineering, phishing/job-scam classification model, risk-scoring logic |
| **Anushka** | Cybersecurity | Webpage & credential-theft indicator detection, domain/WHOIS reputation checks, SSRF protection, sandboxing, rate limiting |
| **Himani** | Frontend & UI | React dashboard, risk-score visualization, redirect timeline & scan history, explainable-result UI |

---

## 🗺️ Development Roadmap

| Phase | Week(s) | Focus |
|---|---|---|
| 1. Foundation | Week 1 | Project setup, React frontend, FastAPI backend, DB setup |
| 2. URL Scanner | Week 2 | URL validation, feature extraction, basic rule engine |
| 3. Redirect Engine | Week 3 | Redirect chain tracking, loop detection, final URL extraction |
| 4. Webpage Analysis | Week 4 | HTML analysis, login/password field detection |
| 5. ML Model | Weeks 5–6 | Dataset, feature engineering, model training, risk scoring |
| 6. Job & Email Scam Detection | Week 7 | Email parser, job-scam keyword & payment/urgency detection |
| 7. Dashboard | Week 8 | Risk dashboard, redirect timeline, scan history |
| 8. Security & Deployment | Weeks 9–10 | SSRF protection, sandboxing, rate limiting, Docker, cloud deployment |

**Current status:** All four modules (ML, cybersecurity, backend, frontend) have been developed independently and pushed to the shared repo. Integration into a single connected pipeline is the next step.

---

## 🚀 Getting Started

> ⚠️ Setup instructions will be finalized once modules are merged. Placeholder steps below.

```bash
# Clone the repository
git clone https://github.com/Aastha15Thakur/Phishing-Detection-Mini-Project-.git
cd Phishing-Detection-Mini-Project-

# Backend setup
cd backend
pip install -r requirements.txt
uvicorn main:app --reload

# Frontend setup
cd frontend
npm install
npm start
```

---

## 🔮 Future Scope

- Browser extension for real-time warnings
- Email plugin for automatic scanning
- WhatsApp / Telegram link scanner
- QR code scam detection
- Screenshot-based scam detection
- Real-time threat-intelligence feed integration
- AI security assistant ("Why is this internship offer suspicious?")

---

## 📄 License

This project is developed as part of an academic mini project. License to be added.

---

## 🔗 Repository

[github.com/Aastha15Thakur/Phishing-Detection-Mini-Project-](https://github.com/Aastha15Thakur/Phishing-Detection-Mini-Project-)
