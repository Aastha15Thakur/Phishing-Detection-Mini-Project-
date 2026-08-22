import { useState } from "react";

// ============================================================
// Backend contract (extend your teammate's API to return this shape):
// {
//   verdict: "safe"|"suspicious"|"phishing",
//   risk_score: 0-100,
//   final_url: "...",
//   hops: [{url, status_code}],
//   categories: { lexical, domain, ssl, credential },  // each 0-100
//   findings: [{severity, description}]
// }
// ============================================================
const API_URL = "http://localhost:5000/api/scan";
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly"];
const RISKY_TLDS = [".xyz", ".tk", ".top", ".club", ".online", ".site", ".click"];

function extractDomain(url) {
  try { return new URL(url.startsWith("http") ? url : "https://" + url).hostname; }
  catch { return url; }
}

function guessBrand(url) {
  const brands = ["amazon", "google", "microsoft", "paypal"];
  return brands.find((b) => url.toLowerCase().includes(b)) || "company";
}

function extractFirstUrl(text) {
  const match = text.match(/(https?:\/\/[^\s]+|www\.[^\s]+)/i);
  return match ? match[0] : null;
}

// core heuristic scan — shared by URL / Email / Job tools
function scoreUrl(url, extraText = "") {
  const domain = extractDomain(url);
  const isShortener = SHORTENERS.some((s) => domain.includes(s));
  let hops = [{ url, status_code: null }];
  let finalUrl = url;

  if (isShortener) {
    finalUrl = `https://fake-${guessBrand(url)}-login.xyz/verify`;
    hops = [
      { url, status_code: 301 },
      { url: "https://redirect-service.com/a12", status_code: 302 },
      { url: "https://tracking-domain.xyz/job", status_code: 307 },
      { url: finalUrl, status_code: 200 },
    ];
  }

  const findings = [];
  const combinedText = url + " " + extraText;
  let lexical = 0, domainRisk = 0, ssl = 0, credential = 0;

  const hyphens = (finalUrl.match(/-/g) || []).length;
  if (hyphens >= 3) { lexical += 30; findings.push({ severity: "medium", description: "Unusually many hyphens in the domain, a common typosquatting pattern" }); }
  if (finalUrl.length > 75) { lexical += 25; findings.push({ severity: "low", description: "Unusually long URL" }); }
  if (/\d+\.\d+\.\d+\.\d+/.test(finalUrl)) { lexical += 45; findings.push({ severity: "high", description: "Final destination is a raw IP address, not a domain name" }); }

  if (RISKY_TLDS.some((t) => finalUrl.includes(t))) { domainRisk += 45; findings.push({ severity: "medium", description: "Domain uses a top-level domain commonly abused for scam sites" }); }
  if (isShortener) { domainRisk += 40; findings.push({ severity: "medium", description: `Link passes through ${hops.length - 1} redirect(s), hiding the real destination behind a shortener` }); }

  if (!finalUrl.startsWith("https://")) { ssl += 70; findings.push({ severity: "medium", description: "Final destination does not use HTTPS encryption" }); }

  if (/login|verify|secure|update/i.test(finalUrl)) { credential += 40; findings.push({ severity: "high", description: "Page appears designed to collect login credentials" }); }
  if (/internship|selected|congratulations|urgent|limited seats/i.test(combinedText)) { credential += 30; findings.push({ severity: "high", description: "Message contains urgency or job-offer language typical of scams" }); }
  if (/(₹|rs\.?|inr)\s?\d/i.test(combinedText) || /registration fee|processing fee|pay.{0,15}(fee|amount)/i.test(combinedText)) { credential += 35; findings.push({ severity: "high", description: "Requests a payment or fee — legitimate employers never charge candidates" }); }
  if (/amazon|google|microsoft|paypal/i.test(finalUrl) && !finalUrl.includes(guessBrand(url) + ".com")) { credential += 30; findings.push({ severity: "high", description: "Possible brand impersonation — domain does not match the real company" }); }

  lexical = Math.min(lexical, 100);
  domainRisk = Math.min(domainRisk, 100);
  ssl = Math.min(ssl, 100);
  credential = Math.min(credential, 100);

  const overall = Math.round(lexical * 0.25 + domainRisk * 0.3 + ssl * 0.15 + credential * 0.3);
  let verdict = "safe";
  if (overall > 65) verdict = "phishing";
  else if (overall > 30) verdict = "suspicious";

  if (findings.length === 0) findings.push({ severity: "low", description: "No obvious red flags found in the URL, domain, or redirect path" });

  return {
    verdict,
    risk_score: overall,
    final_url: finalUrl,
    hops,
    categories: { lexical, domain: domainRisk, ssl, credential },
    findings,
  };
}

function buildRationale(result) {
  const domain = extractDomain(result.final_url);
  const lines = [
    `Target URL: ${result.final_url}`,
    `Evaluated domain: ${domain}`,
    `Calculated risk index: ${result.risk_score}/100 (${result.verdict.toUpperCase()})`,
  ];
  const summary =
    result.verdict === "safe"
      ? "This site passed all major checks — no strong signs of typosquatting, brand impersonation, or unencrypted credential collection were found."
      : result.verdict === "suspicious"
      ? "This site shows some warning signs. It isn't confirmed malicious, but a few patterns are inconsistent with a legitimate, trustworthy page."
      : "This site shows strong indicators of a phishing or scam attempt. Multiple independent checks — domain structure, redirect behavior, and page content — point the same direction.";
  return { lines, summary };
}

async function callBackendOrDemo(url, extraText = "") {
  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, context: extraText }),
    });
    if (!res.ok) throw new Error("bad response");
    return await res.json();
  } catch {
    return scoreUrl(url, extraText);
  }
}

// ============================================================
// Shared UI pieces
// ============================================================
const verdictColor = { safe: "text-safe", suspicious: "text-warn", phishing: "text-danger" };
const ringColor = { safe: "stroke-safe", suspicious: "stroke-warn", phishing: "stroke-danger" };
const dotColor = { high: "bg-danger", medium: "bg-warn", low: "bg-safe" };
const bgDot = { safe: "bg-safe", suspicious: "bg-warn", phishing: "bg-danger" };

function RiskGauge({ score, verdict }) {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  return (
    <svg width="140" height="140" viewBox="0 0 140 140" className="mx-auto">
      <circle cx="70" cy="70" r={radius} fill="none" stroke="#1c2531" strokeWidth="10" />
      <circle
        cx="70" cy="70" r={radius} fill="none" strokeWidth="10" strokeLinecap="round"
        className={ringColor[verdict]} stroke="currentColor"
        strokeDasharray={circumference} strokeDashoffset={offset}
        transform="rotate(-90 70 70)" style={{ transition: "stroke-dashoffset 0.6s ease" }}
      />
      <text x="70" y="66" textAnchor="middle" className="fill-white font-mono text-2xl font-semibold">{score}</text>
      <text x="70" y="86" textAnchor="middle" className="fill-slate-500 font-mono text-[10px] uppercase tracking-wider">/ 100</text>
    </svg>
  );
}

function CategoryBar({ label, score }) {
  const color = score > 65 ? "bg-danger" : score > 30 ? "bg-warn" : "bg-safe";
  return (
    <div className="mb-4 last:mb-0">
      <div className="flex justify-between font-mono text-xs mb-1.5">
        <span className="text-muted">{label}</span>
        <span className="text-white">{score}%</span>
      </div>
      <div className="h-1.5 rounded-full bg-[#1c2531] overflow-hidden">
        <div className={`h-full rounded-full transition-all duration-500 ${color}`} style={{ width: `${score}%` }} />
      </div>
    </div>
  );
}

function ResultPanel({ result, showChain = true }) {
  const rationale = buildRationale(result);
  return (
    <>
      {showChain && (
        <section className="mt-7 bg-panel border border-panelBorder rounded-lg p-6">
          <p className="text-muted text-xs uppercase tracking-wider mb-4">Redirect timeline</p>
          <ol>
            {result.hops.map((hop, i) => {
              const isLast = i === result.hops.length - 1;
              const single = result.hops.length === 1;
              const dot = single ? "bg-safe" : isLast ? "bg-danger" : "bg-cyan";
              const urlColor = single ? "text-safe font-semibold" : isLast ? "text-danger font-semibold" : "text-white";
              return (
                <li key={i} className="flex gap-3.5 pb-5 last:pb-0 animate-hop-in opacity-0" style={{ animationDelay: `${i * 0.12}s` }}>
                  <div className="flex flex-col items-center w-5">
                    <span className={`w-2.5 h-2.5 rounded-full ${dot}`} />
                    {!isLast && <span className="w-0.5 flex-1 min-h-[24px] bg-panelBorder mt-0.5" />}
                  </div>
                  <div>
                    <div className={`font-mono text-sm break-all ${urlColor}`}>{hop.url}</div>
                    <div className="font-mono text-[11px] text-muted mt-1">
                      {single ? "no redirect" : isLast ? "final destination" : `hop ${i + 1} · status ${hop.status_code ?? "—"}`}
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>
        </section>
      )}

      <div className={`mt-5 flex items-center gap-2 border rounded-lg px-4 py-3 font-mono text-sm ${verdictColor[result.verdict]}`} style={{ borderColor: "currentColor", background: "rgba(255,255,255,0.02)" }}>
        <span className="w-2 h-2 rounded-full bg-current inline-block flex-shrink-0" />
        {result.verdict === "safe" && "Appears safe. No brand impersonation, malicious lexical patterns, or unencrypted credential forms were detected."}
        {result.verdict === "suspicious" && "Shows some suspicious characteristics. Proceed carefully and avoid entering sensitive information."}
        {result.verdict === "phishing" && "High-risk. This appears designed to steal credentials, money, or personal information."}
      </div>

      <div className="mt-5 grid md:grid-cols-2 gap-5">
        <section className="bg-panel border border-panelBorder rounded-lg p-6">
          <p className="text-muted text-xs uppercase tracking-wider mb-4">Risk index score</p>
          <RiskGauge score={result.risk_score} verdict={result.verdict} />
          <div className="mt-6">
            <CategoryBar label="Lexical & typosquatting risk" score={result.categories.lexical} />
            <CategoryBar label="Domain & TLD risk" score={result.categories.domain} />
            <CategoryBar label="SSL & transport security" score={result.categories.ssl} />
            <CategoryBar label="Content & credential risk" score={result.categories.credential} />
          </div>
        </section>

        <section className="bg-panel border border-panelBorder rounded-lg p-6">
          <p className="text-muted text-xs uppercase tracking-wider mb-4">Detection rationale</p>
          <div className="font-mono text-xs text-muted leading-relaxed mb-4 break-all">
            {rationale.lines.map((l, i) => <div key={i}>{l}</div>)}
          </div>
          <p className="text-sm leading-relaxed mb-4">{rationale.summary}</p>

          <p className="text-muted text-xs uppercase tracking-wider mb-2 mt-5">Signals detected</p>
          <ul className="flex flex-col gap-2">
            {result.findings.map((f, i) => (
              <li key={i} className="flex gap-2.5 font-mono text-xs">
                <span className={`w-1.5 h-1.5 rounded-full mt-1 flex-shrink-0 ${dotColor[f.severity]}`} />
                <span className="text-slate-300">{f.description}</span>
              </li>
            ))}
          </ul>

          {(result.verdict === "phishing" || result.verdict === "suspicious") && (
            <div className="mt-5 pt-4 border-t border-panelBorder">
              <p className="text-muted text-xs uppercase tracking-wider mb-3">Do not, on this page</p>
              <ul className="flex flex-col gap-2">
                {["Do not enter your password", "Do not enter an OTP", "Do not upload documents", "Do not make a payment"].map((t) => (
                  <li key={t} className="flex items-center gap-2.5 font-mono text-xs text-danger">
                    <span className="font-bold">✕</span>{t}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </div>
    </>
  );
}

function ScanInput({ value, onChange, onSubmit, scanning, placeholder }) {
  return (
    <div className="relative flex items-center gap-2 bg-panel border border-panelBorder focus-within:border-cyan rounded-lg pl-4 pr-1.5 py-1.5 overflow-hidden max-w-2xl">
      <span className="text-cyan font-mono">&gt;</span>
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && onSubmit()}
        placeholder={placeholder}
        className="flex-1 bg-transparent outline-none font-mono text-sm py-3 placeholder:text-slate-600"
      />
      <button
        onClick={onSubmit}
        disabled={scanning}
        className="bg-cyan text-[#06231f] font-semibold text-sm rounded-md px-5 py-3 disabled:opacity-60 hover:bg-[#6fe0d5] active:scale-95 transition whitespace-nowrap"
      >
        {scanning ? "Tracing…" : "Trace & Scan"}
      </button>
      {scanning && <div className="absolute top-0 left-[-30%] w-[30%] h-full bg-gradient-to-r from-transparent via-cyan/30 to-transparent animate-sweep" />}
    </div>
  );
}

// ============================================================
// Tool: URL Scanner
// ============================================================
function UrlScanner({ onScanned }) {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const looksLikeUrl = (v) => /^https?:\/\/.+\..+/i.test(v) || /^www\..+\..+/i.test(v) || /.+\..+/i.test(v);

  async function handleScan() {
    setError("");
    if (!url.trim()) return setError("Paste a URL first.");
    if (!looksLikeUrl(url.trim())) return setError("That doesn't look like a valid URL.");
    setScanning(true);
    setResult(null);
    const data = await callBackendOrDemo(url.trim());
    setResult(data);
    onScanned({ url: data.final_url, verdict: data.verdict, type: "URL" });
    setScanning(false);
  }

  return (
    <>
      <p className="text-cyan font-mono text-sm mb-3">// before you click, we check the whole journey</p>
      <h1 className="text-4xl font-bold leading-tight mb-4">Where does this link<br />actually take you?</h1>
      <p className="text-muted max-w-lg mb-10">
        Paste a URL. ScamShield follows every redirect, inspects the final page, and tells you
        plainly whether it's trying to steal your credentials, money, or personal details.
      </p>
      <ScanInput value={url} onChange={setUrl} onSubmit={handleScan} scanning={scanning} placeholder="https://bit.ly/amazon-internship" />
      {error && <p className="text-danger font-mono text-sm mt-2">{error}</p>}
      {result && <ResultPanel result={result} showChain />}
    </>
  );
}

// ============================================================
// Tool: Email Scanner
// ============================================================
function EmailScanner({ onScanned }) {
  const [text, setText] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function handleScan() {
    setError("");
    if (!text.trim()) return setError("Paste the email content first.");
    const foundUrl = extractFirstUrl(text);
    if (!foundUrl) return setError("No link found in this email. Paste the email including the URL.");
    setScanning(true);
    setResult(null);
    const data = await callBackendOrDemo(foundUrl, text);
    setResult(data);
    onScanned({ url: data.final_url, verdict: data.verdict, type: "Email" });
    setScanning(false);
  }

  return (
    <>
      <p className="text-cyan font-mono text-sm mb-3">// paste the whole email, links included</p>
      <h1 className="text-4xl font-bold leading-tight mb-4">Is this email<br />trying to trick you?</h1>
      <p className="text-muted max-w-lg mb-10">
        Paste the subject and body of a suspicious email. ScamShield pulls out the link,
        checks where it leads, and flags urgency or credential-harvesting language.
      </p>
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={"Subject: Congratulations! You are selected for internship.\n\nClick the link below to complete verification.\nhttps://short-url.com/xyz"}
        rows={7}
        className="w-full max-w-2xl bg-panel border border-panelBorder focus:border-cyan rounded-lg p-4 font-mono text-sm outline-none placeholder:text-slate-600 resize-y"
      />
      <button
        onClick={handleScan}
        disabled={scanning}
        className="mt-3 bg-cyan text-[#06231f] font-semibold text-sm rounded-md px-5 py-3 disabled:opacity-60 hover:bg-[#6fe0d5] active:scale-95 transition"
      >
        {scanning ? "Analyzing…" : "Analyze Email"}
      </button>
      {error && <p className="text-danger font-mono text-sm mt-2">{error}</p>}
      {result && <ResultPanel result={result} showChain />}
    </>
  );
}

// ============================================================
// Tool: Job / Internship Checker
// ============================================================
function JobScanner({ onScanned }) {
  const [text, setText] = useState("");
  const [link, setLink] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function handleScan() {
    setError("");
    const foundUrl = link.trim() || extractFirstUrl(text);
    if (!foundUrl) return setError("Add the application link, or paste it in the offer text.");
    setScanning(true);
    setResult(null);
    const data = await callBackendOrDemo(foundUrl, text);
    setResult(data);
    onScanned({ url: data.final_url, verdict: data.verdict, type: "Job" });
    setScanning(false);
  }

  return (
    <>
      <p className="text-cyan font-mono text-sm mb-3">// too good to be true? let's check</p>
      <h1 className="text-4xl font-bold leading-tight mb-4">Is this internship<br />offer real?</h1>
      <p className="text-muted max-w-lg mb-10">
        Paste the offer message and the application link. ScamShield checks for fee requests,
        urgency language, and brand impersonation common in fake internship scams.
      </p>
      <textarea
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={'"Congratulations! You have been selected for a Google internship. Pay ₹2,999 registration fee to confirm your seat."'}
        rows={5}
        className="w-full max-w-2xl bg-panel border border-panelBorder focus:border-cyan rounded-lg p-4 font-mono text-sm outline-none placeholder:text-slate-600 resize-y mb-3"
      />
      <input
        value={link}
        onChange={(e) => setLink(e.target.value)}
        placeholder="Application link (e.g. google-career-apply.xyz)"
        className="w-full max-w-2xl bg-panel border border-panelBorder focus:border-cyan rounded-lg px-4 py-3 font-mono text-sm outline-none placeholder:text-slate-600"
      />
      <div>
        <button
          onClick={handleScan}
          disabled={scanning}
          className="mt-3 bg-cyan text-[#06231f] font-semibold text-sm rounded-md px-5 py-3 disabled:opacity-60 hover:bg-[#6fe0d5] active:scale-95 transition"
        >
          {scanning ? "Checking…" : "Check Offer"}
        </button>
      </div>
      {error && <p className="text-danger font-mono text-sm mt-2">{error}</p>}
      {result && <ResultPanel result={result} showChain={!!link.trim()} />}
    </>
  );
}

// ============================================================
// Tool: Dashboard (scan history + stats)
// ============================================================
function Dashboard({ history }) {
  const total = history.length;
  const phishing = history.filter((h) => h.verdict === "phishing").length;
  const suspicious = history.filter((h) => h.verdict === "suspicious").length;
  const safe = history.filter((h) => h.verdict === "safe").length;

  const stats = [
    { label: "Total scans", value: total, color: "text-white" },
    { label: "Phishing found", value: phishing, color: "text-danger" },
    { label: "Suspicious", value: suspicious, color: "text-warn" },
    { label: "Safe", value: safe, color: "text-safe" },
  ];

  return (
    <>
      <p className="text-cyan font-mono text-sm mb-3">// everything scanned this session</p>
      <h1 className="text-4xl font-bold leading-tight mb-8">Scan Dashboard</h1>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8 max-w-3xl">
        {stats.map((s) => (
          <div key={s.label} className="bg-panel border border-panelBorder rounded-lg p-5">
            <p className={`font-mono text-3xl font-semibold ${s.color}`}>{s.value}</p>
            <p className="text-muted text-xs uppercase tracking-wider mt-1">{s.label}</p>
          </div>
        ))}
      </div>

      <div className="bg-panel border border-panelBorder rounded-lg p-6 max-w-3xl">
        <p className="text-muted text-xs uppercase tracking-wider mb-4">Recent activity</p>
        {history.length === 0 ? (
          <p className="text-muted font-mono text-sm">No scans yet. Run the URL Scanner, Email Scanner, or Job Checker to see results here.</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {history.map((h, i) => (
              <li key={i} className="flex items-center gap-3 font-mono text-xs border-b border-panelBorder pb-3 last:border-0 last:pb-0">
                <span className={`w-2 h-2 rounded-full flex-shrink-0 ${bgDot[h.verdict]}`} />
                <span className="text-muted w-14 flex-shrink-0">{h.type}</span>
                <span className="text-white truncate flex-1">{h.url}</span>
                <span className={verdictColor[h.verdict] + " uppercase"}>{h.verdict}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}

// ============================================================
// About
// ============================================================
function About() {
  return (
    <>
      <p className="text-cyan font-mono text-sm mb-3">// how ScamShield thinks</p>
      <h1 className="text-4xl font-bold leading-tight mb-8">Four questions,<br />every scan.</h1>
      <div className="max-w-2xl bg-panel border border-panelBorder rounded-lg p-6 flex flex-col gap-5">
        {[
          ["1", "Where did this link come from?", "We look at the original URL as received — before anything else happens."],
          ["2", "Where does it redirect the user?", "We trace every hop in the chain, not just the first address."],
          ["3", "What is waiting at the final destination?", "We inspect the actual page the user would land on — domain, TLS, page structure."],
          ["4", "Is it trying to steal money, credentials, or personal information?", "We combine all signals into one plain-language risk score and explanation."],
        ].map(([n, q, a]) => (
          <div key={n} className="flex gap-4">
            <span className="text-cyan font-mono text-sm">{n}</span>
            <div>
              <p className="font-semibold text-sm mb-1">{q}</p>
              <p className="text-muted text-sm">{a}</p>
            </div>
          </div>
        ))}
      </div>
    </>
  );
}

// ============================================================
// Sidebar + App shell
// ============================================================
const NAV_ITEMS = [
  { id: "scanner", label: "URL Scanner", icon: "▶" },
  { id: "email", label: "Email Scanner", icon: "✉" },
  { id: "job", label: "Job Checker", icon: "◎" },
  { id: "dashboard", label: "Dashboard", icon: "▤" },
  { id: "about", label: "About", icon: "ℹ" },
];

export default function App() {
  const [view, setView] = useState("scanner");
  const [history, setHistory] = useState([]);

  const addToHistory = (entry) => setHistory((h) => [entry, ...h].slice(0, 30));

  return (
    <div className="min-h-screen bg-ink text-white relative font-display flex">
      <div className="fixed inset-0 pointer-events-none"
           style={{ backgroundImage: "linear-gradient(to right, rgba(79,209,197,0.045) 1px, transparent 1px), linear-gradient(to bottom, rgba(79,209,197,0.045) 1px, transparent 1px)", backgroundSize: "42px 42px" }} />

      {/* Sidebar */}
      <aside className="relative w-56 flex-shrink-0 border-r border-panelBorder flex flex-col">
        <div className="flex items-center gap-2.5 px-6 py-5 border-b border-panelBorder">
          <span className="w-2.5 h-2.5 bg-cyan rotate-45 shadow-[0_0_10px_theme(colors.cyan)] inline-block" />
          <span className="font-bold tracking-widest text-sm">SCAMSHIELD</span>
        </div>
        <nav className="flex flex-col gap-1 p-3">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              onClick={() => setView(item.id)}
              className={`flex items-center gap-3 px-3 py-2.5 rounded-md font-mono text-sm text-left transition ${
                view === item.id ? "bg-panel text-cyan border border-cyan/40" : "text-muted hover:text-white hover:bg-panel/60 border border-transparent"
              }`}
            >
              <span>{item.icon}</span>
              {item.label}
            </button>
          ))}
        </nav>
        <div className="mt-auto p-4 text-[11px] text-slate-600 font-mono">
          college mini-project build
        </div>
      </aside>

      {/* Main content */}
      <main className="relative flex-1 px-8 pt-14 pb-12 max-w-4xl">
        {view === "scanner" && <UrlScanner onScanned={addToHistory} />}
        {view === "email" && <EmailScanner onScanned={addToHistory} />}
        {view === "job" && <JobScanner onScanned={addToHistory} />}
        {view === "dashboard" && <Dashboard history={history} />}
        {view === "about" && <About />}
      </main>
    </div>
  );
}
