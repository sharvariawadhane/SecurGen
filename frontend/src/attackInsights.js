const SESSION_WINDOW_MS = 30 * 60 * 1000;

const intentDescriptions = {
  LOG4SHELL_PROBE: "A request matched a Java/JNDI lookup probe pattern.",
  PATH_TRAVERSAL: "A request matched a path traversal pattern.",
  SQL_INJECTION: "A request matched a SQL injection pattern.",
  AUTH_ATTEMPT: "A request attempted to access an authentication or session route.",
  WEB_SCANNER: "A request matched a common automated scanner pattern.",
  UNCLASSIFIED: "No configured detection rule matched this request.",
};

function eventTime(event) {
  const timestamp = typeof event === "string" ? event : event?.timestamp;
  const parsed = Date.parse(timestamp);
  return Number.isNaN(parsed) ? null : parsed;
}

function routePath(path) {
  return (path || "/").split("?", 1)[0].replace(/\/+$/, "").toLowerCase() || "/";
}

function eventType(event) {
  return event.attackType || "UNCLASSIFIED";
}

function numericRisk(event) {
  const score = Number(event.riskScore);
  return Number.isFinite(score) ? score : 0;
}

function buildSession(identity, events) {
  const firstClassifiedIndex = events.findIndex(
    (event) => eventType(event) !== "UNCLASSIFIED",
  );
  const firstSignalIndex = firstClassifiedIndex < 0 ? null : firstClassifiedIndex;
  const classifiedTypes = [...new Set(
    events.map(eventType).filter((type) => type !== "UNCLASSIFIED"),
  )];
  const riskEvent = events.reduce(
    (highest, event) => numericRisk(event) > numericRisk(highest) ? event : highest,
    events[0],
  );
  const primaryType = riskEvent && eventType(riskEvent) !== "UNCLASSIFIED"
    ? eventType(riskEvent)
    : classifiedTypes[0] || "UNCLASSIFIED";
  const routeCounts = new Map();
  events.forEach((event) => {
    const route = routePath(event.path);
    routeCounts.set(route, (routeCounts.get(route) || 0) + 1);
  });
  const topRoute = [...routeCounts.entries()].sort((a, b) => b[1] - a[1])[0];
  const statuses = [...new Set(events.map((event) => event.statusCode).filter(Boolean))].sort();
  const userAgents = [...new Set(events.map((event) => event.userAgent).filter(Boolean))];
  const firstTime = eventTime(events[0]);
  const lastTime = eventTime(events[events.length - 1]);
  const durationMinutes = firstTime === null || lastTime === null
    ? null
    : Math.max(0, Math.round((lastTime - firstTime) / 60000));
  const insights = [
    `${events.length} request${events.length === 1 ? "" : "s"} across ${routeCounts.size} route${routeCounts.size === 1 ? "" : "s"}${durationMinutes === null ? "" : ` over ${durationMinutes} minute${durationMinutes === 1 ? "" : "s"}`}.`,
  ];

  if (firstSignalIndex === null) {
    insights.push("No configured rule matched a classified attack in this session.");
  } else {
    insights.push(
      `${firstSignalIndex} earlier request${firstSignalIndex === 1 ? "" : "s"} and ${events.length - firstSignalIndex - 1} later request${events.length - firstSignalIndex === 2 ? "" : "s"} surround the first classified signal.`,
    );
  }
  if (classifiedTypes.length > 1) {
    insights.push(`Observed rule matches, in order: ${classifiedTypes.join(" → ")}.`);
  }
  if (topRoute) {
    insights.push(`Most requested route: ${topRoute[0]} (${topRoute[1]} request${topRoute[1] === 1 ? "" : "s"}).`);
  }
  if (statuses.length) {
    insights.push(`Observed response codes: ${statuses.join(", ")}.`);
  }

  const recommendations = [...new Set(
    events
      .slice()
      .sort((a, b) => numericRisk(b) - numericRisk(a))
      .map((event) => event.recommendation)
      .filter(Boolean),
  )].slice(0, 3);

  return {
    id: `${identity}|${events[0].id ?? events[0].timestamp}`,
    events,
    sourceIp: events[0].sourceIp || "Unknown source",
    honeypotId: events[0].honeypotId,
    userAgents,
    firstSeen: events[0].timestamp,
    lastSeen: events[events.length - 1].timestamp,
    firstSignalIndex,
    beforeFirstSignal: firstSignalIndex === null ? null : firstSignalIndex,
    afterFirstSignal: firstSignalIndex === null ? null : events.length - firstSignalIndex - 1,
    classifiedTypes,
    primaryType,
    riskScore: numericRisk(riskEvent || {}),
    severity: riskEvent?.severity || "LOW",
    insights,
    recommendations,
    relatedCampaigns: [],
  };
}

function campaignSignature(event) {
  const type = eventType(event);
  const userAgent = (event.userAgent || "").trim().replace(/\s+/g, " ").toLowerCase();
  if (type === "UNCLASSIFIED" || !userAgent || !event.path) return null;
  return [
    event.honeypotId ?? "unknown-honeypot",
    type,
    (event.method || "").toUpperCase(),
    routePath(event.path),
    userAgent,
  ].join("|");
}

function linkPotentialCampaigns(sessions) {
  const signatureGroups = new Map();
  const sessionsById = new Map(sessions.map((session) => [session.id, session]));

  sessions.forEach((session) => {
    session.events.forEach((event) => {
      const signature = campaignSignature(event);
      if (!signature || eventTime(event) === null) return;
      if (!signatureGroups.has(signature)) signatureGroups.set(signature, []);
      signatureGroups.get(signature).push({ event, session });
    });
  });

  const campaigns = [];
  signatureGroups.forEach((matches) => {
    matches.sort((a, b) => eventTime(a.event) - eventTime(b.event));
    let window = [];
    const saveWindow = () => {
      const sourceIps = [...new Set(window.map(({ event }) => event.sourceIp).filter(Boolean))];
      if (sourceIps.length < 2) return;

      const firstMatch = window[0];
      const lastMatch = window[window.length - 1];
      const campaign = {
        id: `pattern-${campaigns.length + 1}`,
        attackType: eventType(firstMatch.event),
        route: routePath(firstMatch.event.path),
        sourceIps,
        eventCount: window.length,
        firstSeen: firstMatch.event.timestamp,
        lastSeen: lastMatch.event.timestamp,
      };
      campaigns.push(campaign);
      [...new Set(window.map(({ session }) => session.id))].forEach((sessionId) => {
        sessionsById.get(sessionId)?.relatedCampaigns.push(campaign);
      });
    };

    window = [];
    matches.forEach((match) => {
      const firstMatch = window[0];
      if (firstMatch && eventTime(match.event) - eventTime(firstMatch.event) > SESSION_WINDOW_MS) {
        saveWindow();
        window = [];
      }
      window.push(match);
    });
    saveWindow();
  });

  return campaigns;
}

export function getAttackIntent(type) {
  return intentDescriptions[type] || "The detection rule has no description.";
}

export function buildAttackInvestigations(attacks) {
  const sortedEvents = attacks.slice().sort((a, b) => {
    const aTime = eventTime(a) ?? Number.MAX_SAFE_INTEGER;
    const bTime = eventTime(b) ?? Number.MAX_SAFE_INTEGER;
    return aTime - bTime;
  });
  const lastSessionByIdentity = new Map();
  const sessions = [];

  sortedEvents.forEach((event) => {
    const sourceIp = event.sourceIp && event.sourceIp !== "unknown" ? event.sourceIp : null;
    const identity = sourceIp
      ? `${event.honeypotId ?? "unknown-honeypot"}|${sourceIp}`
      : `${event.honeypotId ?? "unknown-honeypot"}|${event.sessionId || event.id || sessions.length}`;
    const timestamp = eventTime(event);
    const current = lastSessionByIdentity.get(identity);
    const canJoin = current
      && timestamp !== null
      && current.lastTime !== null
      && timestamp - current.lastTime <= SESSION_WINDOW_MS;

    if (canJoin) {
      current.events.push(event);
      current.lastTime = timestamp;
    } else {
      const session = {
        identity: `${identity}|${event.id ?? event.timestamp ?? sessions.length}`,
        events: [event],
        lastTime: timestamp,
      };
      sessions.push(session);
      lastSessionByIdentity.set(identity, session);
    }
  });

  const investigations = sessions
    .map(({ identity, events }) => buildSession(identity, events))
    .sort((a, b) => (eventTime(b.lastSeen) ?? 0) - (eventTime(a.lastSeen) ?? 0));
  const campaigns = linkPotentialCampaigns(investigations);

  return { investigations, campaigns };
}

export function getTimelineWindow(investigation, maxVisible = 9) {
  const { events, firstSignalIndex } = investigation;
  if (events.length <= maxVisible) {
    return { events, omittedBefore: 0, omittedAfter: 0 };
  }

  const signalIndex = firstSignalIndex ?? 0;
  let start = Math.max(0, signalIndex - 2);
  let end = Math.min(events.length, start + maxVisible);
  start = Math.max(0, end - maxVisible);
  return {
    events: events.slice(start, end),
    omittedBefore: start,
    omittedAfter: events.length - end,
  };
}
