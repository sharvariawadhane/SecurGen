import assert from "node:assert/strict";
import test from "node:test";
import {
  buildAttackInvestigations,
  getAttackIntent,
  getTimelineWindow,
} from "../src/attackInsights.js";

function event(overrides = {}) {
  return {
    id: 1,
    honeypotId: 7,
    method: "GET",
    path: "/",
    sourceIp: "192.0.2.10",
    userAgent: "DemoBrowser/1.0",
    statusCode: 200,
    timestamp: "2026-12-11T10:00:00",
    attackType: "UNCLASSIFIED",
    severity: "LOW",
    riskScore: 5,
    recommendation: "",
    ...overrides,
  };
}

test("groups a source timeline across half-hour boundaries and marks the first signal", () => {
  const { investigations } = buildAttackInvestigations([
    event({ id: 1, timestamp: "2026-12-11T10:29:00" }),
    event({
      id: 2,
      timestamp: "2026-12-11T10:31:00",
      path: "/search",
      attackType: "SQL_INJECTION",
      severity: "HIGH",
      riskScore: 60,
    }),
    event({
      id: 3,
      timestamp: "2026-12-11T10:35:00",
      method: "POST",
      path: "/login",
      attackType: "AUTH_ATTEMPT",
      severity: "MEDIUM",
      riskScore: 30,
    }),
  ]);

  assert.equal(investigations.length, 1);
  assert.equal(investigations[0].beforeFirstSignal, 1);
  assert.equal(investigations[0].afterFirstSignal, 1);
  assert.equal(investigations[0].primaryType, "SQL_INJECTION");
  assert.equal(investigations[0].riskScore, 60);
  assert.match(investigations[0].insights.join(" "), /1 earlier request and 1 later request/);
});

test("links matching multi-source patterns as heuristic campaigns, not actor identity", () => {
  const { investigations, campaigns } = buildAttackInvestigations([
    event({
      id: 1,
      sourceIp: "192.0.2.10",
      timestamp: "2026-12-11T10:00:00",
      path: "/search?q=one",
      attackType: "SQL_INJECTION",
      riskScore: 55,
      severity: "HIGH",
    }),
    event({
      id: 2,
      sourceIp: "192.0.2.11",
      timestamp: "2026-12-11T10:12:00",
      path: "/search?q=two",
      attackType: "SQL_INJECTION",
      riskScore: 55,
      severity: "HIGH",
    }),
    event({
      id: 3,
      sourceIp: "192.0.2.12",
      timestamp: "2026-12-11T10:14:00",
      userAgent: "DifferentBrowser/2.0",
      path: "/search",
      attackType: "SQL_INJECTION",
      riskScore: 55,
      severity: "HIGH",
    }),
  ]);

  assert.equal(campaigns.length, 1);
  assert.equal(campaigns[0].eventCount, 2);
  assert.deepEqual(campaigns[0].sourceIps, ["192.0.2.10", "192.0.2.11"]);
  assert.equal(investigations[0].relatedCampaigns.length, 0);
  assert.equal(investigations[1].relatedCampaigns.length, 1);
});

test("does not extend a campaign window through chains of adjacent events", () => {
  const { campaigns } = buildAttackInvestigations([
    event({
      id: 1,
      sourceIp: "192.0.2.10",
      timestamp: "2026-12-11T10:00:00",
      path: "/search",
      attackType: "SQL_INJECTION",
    }),
    event({
      id: 2,
      sourceIp: "192.0.2.11",
      timestamp: "2026-12-11T10:20:00",
      path: "/search",
      attackType: "SQL_INJECTION",
    }),
    event({
      id: 3,
      sourceIp: "192.0.2.12",
      timestamp: "2026-12-11T10:40:00",
      path: "/search",
      attackType: "SQL_INJECTION",
    }),
  ]);

  assert.equal(campaigns.length, 1);
  assert.equal(campaigns[0].eventCount, 2);
});

test("keeps the first classified event in a shortened timeline window", () => {
  const events = Array.from({ length: 14 }, (_, index) => event({
    id: index,
    timestamp: new Date(Date.UTC(2026, 11, 11, 10, index)).toISOString(),
    attackType: index === 8 ? "WEB_SCANNER" : "UNCLASSIFIED",
  }));
  const { investigations } = buildAttackInvestigations(events);
  const timeline = getTimelineWindow(investigations[0], 7);

  assert.equal(timeline.events.length, 7);
  assert.ok(timeline.events.some((entry) => entry.attackType === "WEB_SCANNER"));
  assert.equal(timeline.omittedBefore + timeline.omittedAfter + timeline.events.length, events.length);
});

test("describes known detection labels without claiming certainty", () => {
  assert.match(getAttackIntent("AUTH_ATTEMPT"), /attempted to access/);
  assert.match(getAttackIntent("UNCLASSIFIED"), /No configured detection rule matched/);
});
