const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const COOKIE_NAME = "faraz_admin_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24; // 24 hours

function getSecret() {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 8) {
    return process.env.SESSION_SECRET;
  }
  return crypto
    .createHash("sha256")
    .update(`${process.env.ADMIN_PASSWORD || ""}:faraz-dev-session-v1`)
    .digest("hex");
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  const hashA = crypto.createHash("sha256").update(bufA).digest();
  const hashB = crypto.createHash("sha256").update(bufB).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function signToken(email) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
  const payload = Buffer.from(JSON.stringify({ email, exp }), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", getSecret()).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expected = crypto.createHmac("sha256", getSecret()).update(payload).digest("base64url");
  if (!safeEqual(sig, expected)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return false;
    return safeEqual((data.email || "").toLowerCase(), (process.env.ADMIN_EMAIL || "").toLowerCase());
  } catch {
    return false;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  cookieHeader.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      const key = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      out[key] = decodeURIComponent(val);
    }
  });
  return out;
}

function setSecurityHeaders(res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
}

function readBody(req) {
  return new Promise((resolve) => {
    if (req.body && typeof req.body === "object") return resolve(req.body);
    if (typeof req.body === "string") {
      try { return resolve(JSON.parse(req.body)); } catch {}
      const params = new URLSearchParams(req.body);
      return resolve(Object.fromEntries(params.entries()));
    }
    let raw = "";
    req.on("data", (chunk) => {
      if (raw.length < 10000) raw += chunk;
    });
    req.on("end", () => {
      const ct = (req.headers["content-type"] || "").toLowerCase();
      if (ct.includes("application/json")) {
        try { return resolve(JSON.parse(raw || "{}")); } catch { return resolve({}); }
      }
      const params = new URLSearchParams(raw);
      return resolve(Object.fromEntries(params.entries()));
    });
    req.on("error", () => resolve({}));
  });
}

function loginPageHtml(errorMsg = "", configMissing = false) {
  const safeErr = String(errorMsg || "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow" />
  <title>Protected Access — Faraz Dev</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background:
        radial-gradient(circle at 15% 15%, rgba(245, 185, 66, 0.14), transparent 36%),
        radial-gradient(circle at 85% 85%, rgba(16, 185, 129, 0.14), transparent 36%),
        #05080f;
      color: #f8fafc;
    }
    .card {
      width: min(410px, 100%);
      background: rgba(15, 22, 37, 0.9);
      border: 1px solid rgba(245, 185, 66, 0.3);
      border-radius: 24px;
      padding: 32px 26px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
      backdrop-filter: blur(14px);
    }
    .logo {
      width: 56px; height: 56px;
      border-radius: 16px;
      display: grid; place-items: center;
      margin: 0 auto 14px;
      font-weight: 900; font-size: 1.2rem;
      color: #090d16;
      background: linear-gradient(135deg, #f5b942, #f97316);
      box-shadow: 0 10px 26px rgba(245, 185, 66, 0.35);
    }
    h1 { text-align: center; font-size: 1.45rem; margin-bottom: 4px; }
    .sub { text-align: center; color: #94a3b8; font-size: 0.88rem; margin-bottom: 22px; }
    label { display: block; font-size: 0.82rem; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
    input {
      width: 100%; padding: 12px 14px; margin-bottom: 14px;
      border-radius: 12px; border: 1px solid rgba(255,255,255,0.1);
      background: #0b1120; color: #f8fafc; font-size: 0.94rem; outline: none;
    }
    input:focus { border-color: #f5b942; }
    button {
      width: 100%; padding: 13px; border: none; border-radius: 12px;
      background: linear-gradient(135deg, #f5b942, #f97316);
      color: #090d16; font-weight: 800; font-size: 0.96rem; cursor: pointer;
      transition: transform 0.15s ease;
    }
    button:hover { transform: translateY(-2px); }
    .alert {
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid rgba(239, 68, 68, 0.4);
      color: #fca5a5;
      padding: 10px 12px; border-radius: 12px;
      font-size: 0.84rem; margin-bottom: 16px; text-align: center;
    }
    .warn {
      background: rgba(245, 158, 11, 0.14);
      border: 1px solid rgba(245, 158, 11, 0.4);
      color: #fcd34d;
      padding: 10px 12px; border-radius: 12px;
      font-size: 0.82rem; margin-bottom: 16px;
    }
    .back {
      display: block; text-align: center; margin-top: 18px;
      color: #94a3b8; font-size: 0.84rem; text-decoration: none;
    }
    .back:hover { color: #10b981; }
  </style>
</head>
<body>
  <div class="card">
    <div class="logo" style="overflow:hidden;padding:0;"><img src="https://i.ibb.co/rKwzRN9S/file-00000000bf547208afa050d0ecfc8a64.png" alt="Faraz Dev" style="width:100%;height:100%;object-fit:cover;" /></div>
    <h1>Admin Login</h1>
    <p class="sub">Protected server-side access • Faraz Dev</p>
    ${configMissing ? `<div class="warn">Vercel Environment Variables (<b>ADMIN_EMAIL</b> aur <b>ADMIN_PASSWORD</b>) abhi set nahi hue.</div>` : ""}
    ${safeErr ? `<div class="alert">${safeErr}</div>` : ""}
    <form method="POST" action="/admin.html" autocomplete="off">
      <label for="email">Admin Email</label>
      <input id="email" name="email" type="email" required placeholder="Enter admin email" />
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required placeholder="Enter password" />
      <button type="submit">🔒 Unlock Admin Studio</button>
    </form>
    <a class="back" href="/">← Back to Faraz Dev</a>
  </div>
</body>
</html>`;
}

module.exports = async (req, res) => {
  setSecurityHeaders(res);

  const reqUrl = new URL(req.url || "/admin.html", "https://localhost");

  // Block direct attempts to read /private/*
  if (reqUrl.searchParams.get("blocked") === "1") {
    res.statusCode = 404;
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    return res.end("Not Found");
  }

  // Logout
  if (reqUrl.searchParams.get("action") === "logout") {
    res.setHeader("Set-Cookie", `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`);
    res.statusCode = 302;
    res.setHeader("Location", "/admin.html");
    return res.end();
  }

  const adminEmail = (process.env.ADMIN_EMAIL || "").trim();
  const adminPassword = process.env.ADMIN_PASSWORD || "";
  const isConfigured = Boolean(adminEmail && adminPassword);

  // Handle Login POST
  if (req.method === "POST") {
    if (!isConfigured) {
      res.statusCode = 500;
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      return res.end(loginPageHtml("Server configuration incomplete.", true));
    }

    const body = await readBody(req);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    const emailOk = safeEqual(email, adminEmail.toLowerCase());
    const passOk = safeEqual(password, adminPassword);

    if (emailOk && passOk) {
      const token = signToken(adminEmail);
      res.setHeader(
        "Set-Cookie",
        `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SECONDS}`
      );
      res.statusCode = 302;
      res.setHeader("Location", "/admin.html");
      return res.end();
    }

    await new Promise((r) => setTimeout(r, 650));
    res.statusCode = 401;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.end(loginPageHtml("Email ya password ghalat hai. Dobara try karein."));
  }

  // Verify session cookie on GET
  const cookies = parseCookies(req.headers.cookie);
  const authenticated = isConfigured && verifyToken(cookies[COOKIE_NAME]);

  if (!authenticated) {
    res.statusCode = 200;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.end(loginPageHtml("", !isConfigured));
  }

  // Serve protected private/admin.html
  try {
    const filePath = path.join(process.cwd(), "private", "admin.html");
    const html = fs.readFileSync(filePath, "utf8");
    res.statusCode = 200;
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.end(html);
  } catch (err) {
    res.statusCode = 500;
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    return res.end("Admin template missing in /private/admin.html");
  }
};
