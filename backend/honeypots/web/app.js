const express = require("express");

const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 120;
const MAX_REQUEST_BODY_BYTES = 16 * 1024;

const profiles = {
  "SIM-CVE-2021-44228": {
    name: "Enterprise Java Portal",
    routes: ["/", "/login", "/api/search", "/api/health"],
  },
  "SIM-CVE-2019-11043": {
    name: "Legacy Web Portal",
    routes: ["/", "/cgi-bin/status", "/server-status", "/login"],
  },
  "SIM-CVE-2021-41773": {
    name: "Apache Document Portal",
    routes: ["/", "/icons/", "/server-status", "/login"],
  },
  "SIM-SQL-INJECTION": {
    name: "Product Search",
    routes: ["/", "/products", "/search", "/api/search"],
  },
  "SIM-AUTH-BYPASS": {
    name: "Admin Console",
    routes: ["/", "/login", "/admin", "/api/session"],
  },
};

function redactTarget(target) {
  const url = new URL(target, "http://honeypot.local");
  for (const key of url.searchParams.keys()) {
    if (/(?:pass|token|secret|key|auth|session|credential)/i.test(key)) {
      url.searchParams.set(key, "[REDACTED]");
    }
  }
  const query = url.searchParams.toString();
  return query ? `${url.pathname}?${query}` : url.pathname;
}

function renderPortal(profile, message = "") {
  const alert = message ? `<p class="alert" role="alert">${message}</p>` : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${profile.name}</title>
  <style>
    :root { color-scheme: light; font-family: Arial, sans-serif; color: #172033; background: #f3f6fb; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; grid-template-rows: auto 1fr auto; }
    header, footer { padding: 18px max(24px, calc((100% - 1040px) / 2)); background: #10233f; color: white; }
    header { display: flex; justify-content: space-between; align-items: center; }
    header strong { font-size: 18px; letter-spacing: .04em; }
    header span, footer { color: #bdcbe0; font-size: 13px; }
    main { width: min(1040px, calc(100% - 40px)); margin: 48px auto; display: grid; grid-template-columns: 1.2fr .8fr; gap: 48px; align-items: center; }
    h1 { margin: 0 0 16px; font-size: clamp(32px, 5vw, 52px); }
    .intro { color: #52627a; line-height: 1.7; max-width: 520px; }
    .card { padding: 32px; border: 1px solid #e0e6ef; border-radius: 12px; background: white; box-shadow: 0 16px 40px #10233f12; }
    .card h2 { margin: 0 0 8px; }
    .card p { color: #64748b; font-size: 14px; }
    label { display: block; margin-top: 18px; font-size: 13px; font-weight: 600; }
    input { width: 100%; margin-top: 7px; padding: 12px; border: 1px solid #cbd5e1; border-radius: 6px; font: inherit; }
    button { width: 100%; margin-top: 24px; padding: 12px; border: 0; border-radius: 6px; background: #1769aa; color: white; font: inherit; font-weight: 700; cursor: pointer; }
    .alert { padding: 10px 12px; border-radius: 6px; background: #fff1f0; color: #a12622 !important; }
    @media (max-width: 700px) { main { grid-template-columns: 1fr; gap: 28px; margin: 32px auto; } }
  </style>
</head>
<body>
  <header><strong>${profile.name}</strong><span>SECURE ACCESS PORTAL</span></header>
  <main>
    <section>
      <h1>Welcome back</h1>
      <p class="intro">Sign in to access your organization’s secure services and account dashboard.</p>
    </section>
    <section class="card">
      <h2>Sign in</h2>
      <p>Use your organization account to continue.</p>
      ${alert}
      <form action="/login" method="post">
        <label for="username">Username<input id="username" name="username" autocomplete="username"></label>
        <label for="password">Password<input id="password" name="password" type="password" autocomplete="current-password"></label>
        <button type="submit">Continue</button>
      </form>
    </section>
  </main>
  <footer>${profile.name} · Secure services</footer>
</body>
</html>`;
}

function createApp(profileId = process.env.HONEYPOT_PROFILE) {
  const profile = profiles[profileId];
  if (!profile) {
    throw new Error(`Unknown honeypot profile: ${profileId}`);
  }

  const app = express();
  app.disable("x-powered-by");
  if (process.env.HONEYPOT_TRUST_PROXY === "1") {
    app.set("trust proxy", 1);
  }

  app.use((req, res, next) => {
    const event = {
      event: "http_request",
      timestamp: new Date().toISOString(),
      honeypotId: process.env.HONEYPOT_ID || null,
      profileId,
      method: req.method,
      path: redactTarget(req.originalUrl),
      sourceIp: req.ip || "unknown",
      userAgent: (req.get("user-agent") || "").slice(0, 512),
    };

    res.on("finish", () => {
      console.log(JSON.stringify({ ...event, statusCode: res.statusCode }));
    });
    next();
  });

  let rateWindowStartedAt = Date.now();
  let requestsInWindow = 0;
  app.use((req, res, next) => {
    const now = Date.now();
    if (now - rateWindowStartedAt >= RATE_LIMIT_WINDOW_MS) {
      rateWindowStartedAt = now;
      requestsInWindow = 0;
    }

    requestsInWindow += 1;
    if (requestsInWindow > RATE_LIMIT_MAX_REQUESTS) {
      res.set("Retry-After", String(Math.ceil(
        (RATE_LIMIT_WINDOW_MS - (now - rateWindowStartedAt)) / 1000,
      )));
      return res.status(429).json({ message: "Request rate limit exceeded" });
    }
    next();
  });

  app.use((req, res, next) => {
    const contentLength = Number(req.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > MAX_REQUEST_BODY_BYTES) {
      res.set("Connection", "close");
      res.once("finish", () => req.destroy());
      return res.status(413).json({ message: "Request body too large" });
    }

    let receivedBytes = 0;
    req.on("data", (chunk) => {
      receivedBytes += chunk.length;
      if (receivedBytes > MAX_REQUEST_BODY_BYTES && !res.headersSent) {
        res.set("Connection", "close");
        res.once("finish", () => req.destroy());
        res.status(413).json({ message: "Request body too large" });
      }
    });
    next();
  });

  for (const route of profile.routes) {
    app.all(route, (req, res) => {
      req.resume();
      if ((route === "/" || route === "/login") && req.method === "GET") {
        return res.type("html").send(renderPortal(profile));
      }
      if (route === "/login" && req.method === "POST") {
        return res.status(401).type("html").send(renderPortal(profile, "Authentication failed. Please try again."));
      }
      if (route === "/admin" || route === "/api/session") {
        return res.status(401).json({ message: "Authentication required" });
      }
      return res.status(200).json({ service: profile.name, status: "ok" });
    });
  }

  app.use((req, res) => {
    req.resume();
    res.status(404).json({ message: "Not found" });
  });

  return app;
}

module.exports = { createApp, profiles };
