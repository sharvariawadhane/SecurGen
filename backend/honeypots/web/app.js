const express = require("express");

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

function createApp(profileId = process.env.HONEYPOT_PROFILE) {
  const profile = profiles[profileId];
  if (!profile) {
    throw new Error(`Unknown honeypot profile: ${profileId}`);
  }

  const app = express();
  app.disable("x-powered-by");

  app.use((req, res, next) => {
    const event = {
      event: "http_request",
      timestamp: new Date().toISOString(),
      honeypotId: process.env.HONEYPOT_ID || null,
      profileId,
      method: req.method,
      path: redactTarget(req.originalUrl),
      sourceIp: req.socket.remoteAddress || "unknown",
      userAgent: (req.get("user-agent") || "").slice(0, 512),
    };

    res.on("finish", () => {
      console.log(JSON.stringify({ ...event, statusCode: res.statusCode }));
    });
    next();
  });

  for (const route of profile.routes) {
    app.all(route, (req, res) => {
      req.resume();
      if (route === "/login" && req.method === "POST") {
        return res.status(401).json({ message: "Invalid username or password" });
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
