const axios = require("axios");
const cheerio = require("cheerio");
const https = require("https");
const { URL } = require("url");

// ── HTTP Client ────────────────────────────────────────────────
const client = axios.create({
  timeout: 8000,
  httpsAgent: new https.Agent({ rejectUnauthorized: false }),
  headers: {
    "User-Agent": "NetHawk-Scanner/2.0 (Security Research)",
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
  },
  maxRedirects: 3,
  validateStatus: () => true,
});

// ── SQL Injection ──────────────────────────────────────────────
const SQL_ERRORS = [
  /you have an error in your sql syntax/i,
  /warning.*mysql/i,
  /unclosed quotation mark/i,
  /quoted string not properly terminated/i,
  /pg_query.*failed/i,
  /ora-[0-9]{5}/i,
  /microsoft ole db/i,
  /sqlite_exception/i,
  /sqlite3\./i,
  /supplied argument is not a valid mysql/i,
];

const SQL_PAYLOADS = ["'", '"', "' OR '1'='1", "'; --", "1 AND 1=2"];

async function scanSQLi(baseUrl, params) {
  const findings = [];
  for (const [param, value] of Object.entries(params)) {
    for (const payload of SQL_PAYLOADS) {
      try {
        const testUrl = new URL(baseUrl);
        testUrl.searchParams.set(param, payload);
        const resp = await client.get(testUrl.toString());
        if (SQL_ERRORS.some((re) => re.test(resp.data))) {
          findings.push({
            id: "sqli-001",
            type: "SQL Injection",
            severity: "critical",
            location: `GET ?${param}=`,
            description:
              "The application is vulnerable to SQL Injection. An attacker can read, modify or delete database records, bypass authentication, or execute OS commands.",
            evidence: `Payload: ${payload} triggered a SQL error`,
            remediation:
              "Use parameterized queries / prepared statements. Never concatenate user input into SQL strings.",
            cvss: 9.8,
            cve: "CWE-89",
            references: ["https://owasp.org/www-community/attacks/SQL_Injection"],
          });
          return findings;
        }
      } catch (_) {}
    }
  }
  return findings;
}

// ── XSS ───────────────────────────────────────────────────────
const XSS_PAYLOADS = [
  "<script>alert('XSS')</script>",
  '"><script>alert(1)</script>',
  "'><img src=x onerror=alert(1)>",
  "<svg onload=alert(1)>",
];

async function scanXSS(baseUrl, params) {
  const findings = [];
  for (const [param] of Object.entries(params)) {
    for (const payload of XSS_PAYLOADS) {
      try {
        const testUrl = new URL(baseUrl);
        testUrl.searchParams.set(param, payload);
        const resp = await client.get(testUrl.toString());
        if (resp.data && resp.data.includes(payload)) {
          findings.push({
            id: "xss-001",
            type: "Cross-Site Scripting (XSS)",
            severity: "high",
            location: `GET ?${param}=`,
            description:
              "Reflected XSS detected. User input is reflected in the HTML response without encoding, allowing attackers to inject malicious scripts.",
            evidence: `Payload reflected: ${payload.substring(0, 50)}`,
            remediation:
              "HTML-encode all output. Implement a strict Content-Security-Policy header.",
            cvss: 7.2,
            cve: "CWE-79",
            references: ["https://owasp.org/www-community/attacks/xss/"],
          });
          return findings;
        }
      } catch (_) {}
    }
  }
  return findings;
}

// ── Open Redirect ──────────────────────────────────────────────
const REDIRECT_PARAMS = ["url", "redirect", "next", "return", "goto", "target", "dest", "redir"];
const REDIRECT_PROBE = "https://evil-probe-example.com";

async function scanRedirect(baseUrl, params) {
  const findings = [];
  for (const [param, value] of Object.entries(params)) {
    if (REDIRECT_PARAMS.includes(param.toLowerCase())) {
      try {
        const testUrl = new URL(baseUrl);
        testUrl.searchParams.set(param, REDIRECT_PROBE);
        const resp = await client.get(testUrl.toString());
        const location = resp.headers["location"] || "";
        if ([301, 302, 303, 307, 308].includes(resp.status) && location.includes("evil-probe")) {
          findings.push({
            id: "redirect-001",
            type: "Open Redirect",
            severity: "medium",
            location: `GET ?${param}=`,
            description:
              "The application redirects users to arbitrary external URLs without validation, enabling phishing attacks.",
            evidence: `Redirected to: ${location}`,
            remediation:
              "Validate all redirect targets against an allowlist of trusted domains.",
            cvss: 6.1,
            cve: "CWE-601",
            references: ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
          });
        }
      } catch (_) {}
    }
  }
  return findings;
}

// ── Security Headers ───────────────────────────────────────────
const HEADER_CHECKS = [
  {
    header: "content-security-policy",
    name: "Content-Security-Policy",
    severity: "medium",
    cvss: 5.3,
    cve: "CWE-693",
    desc: "No Content-Security-Policy header detected. Without CSP, browsers place no restrictions on resource loading, amplifying XSS impact.",
    fix: "Add: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';",
  },
  {
    header: "strict-transport-security",
    name: "Strict-Transport-Security (HSTS)",
    severity: "high",
    cvss: 7.4,
    cve: "CWE-319",
    desc: "HSTS header missing. Browsers may connect over unencrypted HTTP, enabling man-in-the-middle attacks.",
    fix: "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
  },
  {
    header: "x-frame-options",
    name: "X-Frame-Options",
    severity: "medium",
    cvss: 4.7,
    cve: "CWE-1021",
    desc: "X-Frame-Options missing. The site can be embedded in iframes, enabling clickjacking attacks.",
    fix: "Add: X-Frame-Options: DENY",
  },
  {
    header: "x-content-type-options",
    name: "X-Content-Type-Options",
    severity: "low",
    cvss: 3.7,
    cve: "CWE-693",
    desc: "X-Content-Type-Options: nosniff not set. Browsers may MIME-sniff responses.",
    fix: "Add: X-Content-Type-Options: nosniff",
  },
  {
    header: "referrer-policy",
    name: "Referrer-Policy",
    severity: "low",
    cvss: 3.1,
    cve: "CWE-200",
    desc: "No Referrer-Policy header. Sensitive URL information may leak to third parties.",
    fix: "Add: Referrer-Policy: strict-origin-when-cross-origin",
  },
  {
    header: "permissions-policy",
    name: "Permissions-Policy",
    severity: "low",
    cvss: 2.6,
    cve: "CWE-693",
    desc: "Permissions-Policy header absent. Browser features like camera and microphone are not restricted.",
    fix: "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
  },
];

async function scanHeaders(baseUrl) {
  const findings = [];
  try {
    const resp = await client.get(baseUrl);
    const headers = resp.headers;

    for (const check of HEADER_CHECKS) {
      if (!headers[check.header]) {
        findings.push({
          id: `header-${check.header}`,
          type: `Missing Header: ${check.name}`,
          severity: check.severity,
          location: "HTTP Response Headers",
          description: check.desc,
          evidence: `Header '${check.name}' not present in response.`,
          remediation: check.fix,
          cvss: check.cvss,
          cve: check.cve,
          references: ["https://owasp.org/www-project-secure-headers/"],
        });
      }
    }

    // Check server banner
    if (headers["server"] && /apache\/|nginx\/|iis\/|php\//i.test(headers["server"])) {
      findings.push({
        id: "header-server-banner",
        type: "Information Disclosure: Server Banner",
        severity: "low",
        location: "HTTP Response Headers",
        description: "Server header reveals version information which aids attackers in targeting known vulnerabilities.",
        evidence: `Server: ${headers["server"]}`,
        remediation: "Configure web server to suppress version details in the Server header.",
        cvss: 2.5,
        cve: "CWE-200",
        references: [],
      });
    }

    // Check X-Powered-By
    if (headers["x-powered-by"]) {
      findings.push({
        id: "header-x-powered-by",
        type: "Information Disclosure: X-Powered-By",
        severity: "low",
        location: "HTTP Response Headers",
        description: "X-Powered-By header reveals technology stack information.",
        evidence: `X-Powered-By: ${headers["x-powered-by"]}`,
        remediation: "Remove the X-Powered-By header from server configuration.",
        cvss: 2.5,
        cve: "CWE-200",
        references: [],
      });
    }
  } catch (_) {}
  return findings;
}

// ── CSRF / Cookies ─────────────────────────────────────────────
async function scanCSRF(baseUrl, html) {
  const findings = [];
  try {
    const $ = cheerio.load(html);
    $("form[method='post'], form[method='POST']").each((i, form) => {
      const inputs = $(form).find("input").map((_, el) => $(el).attr("name") || "").get();
      const hasCSRF = inputs.some((name) =>
        ["csrf", "token", "_token", "xsrf", "authenticity_token"].some((k) =>
          name.toLowerCase().includes(k)
        )
      );
      if (!hasCSRF && inputs.length > 0) {
        findings.push({
          id: "csrf-001",
          type: "Missing CSRF Token",
          severity: "medium",
          location: `POST ${$(form).attr("action") || baseUrl}`,
          description:
            "A POST form was found without a CSRF token. Attackers can trick authenticated users into submitting requests on their behalf.",
          evidence: `Form inputs: ${inputs.join(", ")}`,
          remediation:
            "Add a unique, unpredictable CSRF token to every state-changing form and validate it server-side.",
          cvss: 6.5,
          cve: "CWE-352",
          references: ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
        });
      }
    });
  } catch (_) {}
  return findings;
}

// ── SSL/TLS ────────────────────────────────────────────────────
async function scanSSL(baseUrl) {
  const findings = [];
  const parsed = new URL(baseUrl);

  if (parsed.protocol === "http:") {
    findings.push({
      id: "ssl-http",
      type: "No HTTPS",
      severity: "high",
      location: baseUrl,
      description: "The site is accessible over plain HTTP. All traffic is transmitted unencrypted.",
      evidence: "URL uses http:// scheme",
      remediation: "Redirect all HTTP traffic to HTTPS. Configure HSTS.",
      cvss: 7.4,
      cve: "CWE-319",
      references: [],
    });
    return findings;
  }

  // Check HTTP→HTTPS redirect
  try {
    const httpUrl = baseUrl.replace("https://", "http://");
    const resp = await client.get(httpUrl);
    const location = resp.headers["location"] || "";
    if (![301, 302, 307, 308].includes(resp.status) || !location.includes("https")) {
      findings.push({
        id: "ssl-no-redirect",
        type: "HTTP Not Redirected to HTTPS",
        severity: "medium",
        location: httpUrl,
        description: "The HTTP version of the site does not redirect to HTTPS.",
        evidence: `HTTP ${resp.status} - no HTTPS redirect found`,
        remediation: "Configure a permanent 301 redirect from HTTP to HTTPS.",
        cvss: 5.9,
        cve: "CWE-319",
        references: [],
      });
    }
  } catch (_) {}

  return findings;
}

// ── Score Calculator ───────────────────────────────────────────
const SEVERITY_SCORE = { critical: 40, high: 20, medium: 10, low: 5, info: 1 };

function calcScore(findings) {
  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_SCORE[f.severity] || 0), 0);
  return Math.max(0, 100 - penalty);
}

// ── Main Handler ───────────────────────────────────────────────
module.exports = async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  let body = req.body;
  if (!body) {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      body = JSON.parse(Buffer.concat(chunks).toString());
    } catch (_) {
      return res.status(400).json({ error: "Invalid JSON" });
    }
  }

  let { url, modules = ["sqli", "xss", "redirect", "headers", "csrf", "ssl"] } = body;
  if (!url) return res.status(400).json({ error: "URL is required" });
  if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://" + url;

  const start = Date.now();
  const allFindings = [];

  try {
    // Fetch the page once
    let html = "";
    let params = {};
    try {
      const parsed = new URL(url);
      parsed.searchParams.forEach((v, k) => (params[k] = v));
      const resp = await client.get(url);
      html = resp.data || "";
    } catch (_) {}

    // Run modules in parallel
    const tasks = [];
    if (modules.includes("sqli") && Object.keys(params).length > 0) tasks.push(scanSQLi(url, params));
    if (modules.includes("xss") && Object.keys(params).length > 0) tasks.push(scanXSS(url, params));
    if (modules.includes("redirect")) tasks.push(scanRedirect(url, params));
    if (modules.includes("headers")) tasks.push(scanHeaders(url));
    if (modules.includes("csrf") && html) tasks.push(scanCSRF(url, html));
    if (modules.includes("ssl")) tasks.push(scanSSL(url));

    const results = await Promise.allSettled(tasks);
    results.forEach((r) => { if (r.status === "fulfilled") allFindings.push(...r.value); });

    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    allFindings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });

    return res.status(200).json({
      target: url,
      scanned_at: new Date().toISOString(),
      scan_duration_seconds: ((Date.now() - start) / 1000).toFixed(2),
      risk_score: calcScore(allFindings),
      severity_counts: counts,
      total_findings: allFindings.length,
      findings: allFindings,
    });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
};
