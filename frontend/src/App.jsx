import { useEffect, useState } from "react";
import {
  buildAttackInvestigations,
  getAttackIntent,
  getTimelineWindow,
} from "./attackInsights.js";
import "./App.css";

const API = import.meta.env.VITE_API_BASE_URL || "http://localhost:8080/api";

function formatTimestamp(timestamp) {
  return timestamp ? new Date(timestamp).toLocaleString() : "Time unavailable";
}

function App() {
  const [honeypots, setHoneypots] = useState([]);
  const [attacks, setAttacks] = useState([]);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [loading, setLoading] = useState(true);
  const [deploying, setDeploying] = useState(false);
  const [summarizing, setSummarizing] = useState(null);
  const [backendConnected, setBackendConnected] = useState(null);
  const [showWizard, setShowWizard] = useState(false);
  const [error, setError] = useState("");
  const [eventSearch, setEventSearch] = useState("");
  const [attackTypeFilter, setAttackTypeFilter] = useState("ALL");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [investigationLimit, setInvestigationLimit] = useState(12);
  const [form, setForm] = useState({
    name: "",
    type: "WEB",
    vulnerabilityId: "",
  });

  const fetchData = async () => {
    try {
      const [honeypotResponse, attackResponse, vulnerabilityResponse] =
        await Promise.all([
          fetch(`${API}/honeypots`),
          fetch(`${API}/attack-logs`),
          fetch(`${API}/vulnerabilities?backend=WEB`),
        ]);

      if (!honeypotResponse.ok || !attackResponse.ok || !vulnerabilityResponse.ok) {
        throw new Error("Backend request failed");
      }

      setHoneypots(await honeypotResponse.json());
      setAttacks(await attackResponse.json());
      const vulnerabilityData = await vulnerabilityResponse.json();
      setVulnerabilities(vulnerabilityData);
      setBackendConnected(true);
      setError("");

      setForm((current) => ({
        ...current,
        vulnerabilityId: current.vulnerabilityId || vulnerabilityData[0]?.id || "",
      }));
    } catch (err) {
      console.error("Failed to fetch SecuriGen data:", err);
      setError("Could not connect to the SecuriGen backend.");
      setBackendConnected(false);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 5000);
    return () => clearInterval(interval);
  }, []);

  const openWizard = () => {
    setError("");
    setForm({
      name: "",
      type: "WEB",
      vulnerabilityId: vulnerabilities[0]?.id || "",
    });
    setShowWizard(true);
  };

  const createAndDeploy = async (event) => {
    event.preventDefault();

    if (!form.name.trim() || !form.vulnerabilityId) {
      setError("Enter a honeypot name and select a vulnerability.");
      return;
    }

    try {
      setDeploying(true);
      setError("");

      const createResponse = await fetch(`${API}/honeypots`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: form.name.trim(),
          type: form.type,
          vulnerabilityId: form.vulnerabilityId,
          vulnerabilityName:
            vulnerabilities.find((v) => v.id === form.vulnerabilityId)?.name || "",
          status: "STOPPED",
        }),
      });

      if (!createResponse.ok) {
        throw new Error(await createResponse.text());
      }

      const created = await createResponse.json();

      const deployResponse = await fetch(
        `${API}/honeypots/${created.id}/deploy`,
        { method: "POST" }
      );

      if (!deployResponse.ok) {
        throw new Error(await deployResponse.text());
      }

      setShowWizard(false);
      await fetchData();
    } catch (err) {
      console.error("Honeypot deployment failed:", err);
      setError(err.message || "Honeypot deployment failed.");
    } finally {
      setDeploying(false);
    }
  };

  const deployHoneypot = async (honeypotId) => {
    try {
      setDeploying(true);
      setError("");
      const response = await fetch(`${API}/honeypots/${honeypotId}/deploy`, {
        method: "POST",
      });
      if (!response.ok) throw new Error(await response.text());
      await fetchData();
    } catch (err) {
      console.error("Honeypot deployment failed:", err);
      setError(err.message || "Honeypot deployment failed.");
    } finally {
      setDeploying(false);
    }
  };

  const redeployHoneypot = async (honeypotId) => {
    const confirmed = window.confirm(
      "Redeploy this honeypot with the latest settings? Pending Docker logs will be ingested first, then its container and public tunnel will be recreated.",
    );
    if (!confirmed) return;

    try {
      setDeploying(true);
      setError("");

      const ingestionResponse = await fetch(`${API}/attack-logs`);
      if (!ingestionResponse.ok) {
        throw new Error("Could not ingest pending attack logs before redeployment.");
      }
      await ingestionResponse.json();

      const response = await fetch(`${API}/honeypots/${honeypotId}/deploy`, {
        method: "POST",
      });
      if (!response.ok) throw new Error(await response.text());
      await fetchData();
    } catch (err) {
      console.error("Honeypot redeployment failed:", err);
      setError(err.message || "Honeypot redeployment failed.");
    } finally {
      setDeploying(false);
    }
  };

  const summarizeAttack = async (attackId) => {
    try {
      setSummarizing(attackId);
      setError("");
      const response = await fetch(`${API}/attack-logs/${attackId}/summarize`, {
        method: "POST",
      });
      if (!response.ok) throw new Error(await response.text());
      const summarized = await response.json();
      setAttacks((current) =>
        current.map((attack) => attack.id === summarized.id ? summarized : attack)
      );
    } catch (err) {
      console.error("Event summary failed:", err);
      setError(err.message || "Event summary failed. Check that the local LLM is running.");
    } finally {
      setSummarizing(null);
    }
  };

  const { investigations, campaigns } = buildAttackInvestigations(attacks);
  const visibleInvestigations = investigations.filter((investigation) =>
    investigation.events.some((attack) => {
      const search = eventSearch.trim().toLowerCase();
      const matchesSearch = !search || [attack.path, attack.sourceIp, attack.userAgent]
        .some((value) => value?.toLowerCase().includes(search));
      const matchesType = attackTypeFilter === "ALL"
        || (attack.attackType || "UNCLASSIFIED") === attackTypeFilter;
      const matchesSeverity = severityFilter === "ALL" || attack.severity === severityFilter;
      return matchesSearch && matchesType && matchesSeverity;
    })
  );
  const attackTypes = Array.from(
    new Set(attacks.map((attack) => attack.attackType || "UNCLASSIFIED")),
  ).sort();
  const observedSources = new Set(investigations.map((investigation) => investigation.sourceIp)).size;
  const highRiskInvestigations = investigations.filter(
    (investigation) => ["HIGH", "CRITICAL"].includes(investigation.severity),
  ).length;

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1>SecuriGen</h1>
          <p>AI-Powered Cyber Defense Platform</p>
        </div>
        <div className="system-status">
          <span className={`status-dot ${backendConnected === false ? "status-dot-error" : ""}`}></span>
          {backendConnected === null ? "Connecting..." : backendConnected ? "Backend Connected" : "Backend Unavailable"}
        </div>
      </header>

      <main className="dashboard">
        {error && <div className="error-banner">{error}</div>}

        <section className="stats">
          <div className="stat-card">
            <span className="stat-title">Honeypots</span>
            <strong>{honeypots.length}</strong>
          </div>
          <div className="stat-card">
            <span className="stat-title">Recent Events (max 200)</span>
            <strong>{attacks.length}</strong>
          </div>
          <div className="stat-card">
            <span className="stat-title">Running</span>
            <strong>{honeypots.filter((h) => h.status === "RUNNING").length}</strong>
          </div>
          <div className="stat-card">
            <span className="stat-title">High / Critical risk</span>
            <strong>{attacks.filter((attack) => ["HIGH", "CRITICAL"].includes(attack.severity)).length}</strong>
          </div>
        </section>

        <section className="section">
          <div className="section-header">
            <div>
              <h2>Honeypots</h2>
              <p>Manage your deployed deception environments</p>
            </div>
            <button className="primary-button" onClick={openWizard}>
              + Deploy Honeypot
            </button>
          </div>

          {loading ? (
            <div className="empty-state">Loading honeypots...</div>
          ) : honeypots.length === 0 ? (
            <div className="empty-state">
              <h3>No honeypots yet</h3>
              <p>Deploy a deterministic decoy service to start capturing suspicious activity.</p>
              <button className="primary-button" onClick={openWizard}>Deploy Honeypot</button>
            </div>
          ) : (
            <div className="honeypot-grid">
              {honeypots.map((honeypot) => (
                <div className="honeypot-card" key={honeypot.id}>
                  <div className="honeypot-top">
                    <div>
                      <h3>{honeypot.name}</h3>
                      <span className="honeypot-type">{honeypot.type}</span>
                    </div>
                    <span className={honeypot.status === "RUNNING" ? "running" : "stopped"}>
                      {honeypot.status}
                    </span>
                  </div>

                  <div className="vulnerability-badge">
                    <span>Simulation</span>
                    <strong>{honeypot.vulnerabilityName || "Not selected"}</strong>
                  </div>

                  <div className="honeypot-details">
                    <div><span>Port</span><strong>{honeypot.port || "—"}</strong></div>
                    <div><span>Container</span><strong>{honeypot.containerId || "Not deployed"}</strong></div>
                  </div>

                  {honeypot.publicUrl && (
                    <a className="public-url" href={honeypot.publicUrl} target="_blank" rel="noreferrer">
                      Public decoy URL: {honeypot.publicUrl}
                    </a>
                  )}

                  {honeypot.status === "RUNNING" ? (
                    <button
                      className="deploy-button redeploy-button"
                      onClick={() => redeployHoneypot(honeypot.id)}
                      disabled={deploying}
                    >
                      {deploying ? "Redeploying..." : "Redeploy with latest settings"}
                    </button>
                  ) : (
                    <button
                      className="deploy-button"
                      onClick={() => deployHoneypot(honeypot.id)}
                      disabled={deploying}
                    >
                      {deploying ? "Deploying..." : "Deploy & expose"}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="section">
          <div className="section-header">
            <div>
              <h2>Recent Attacks</h2>
              <p>Evidence-based investigations of source, intent, sequence, risk, and response</p>
            </div>
          </div>

          <div className="investigation-overview">
            <div><span>Observed sources</span><strong>{observedSources}</strong></div>
            <div><span>Source sessions</span><strong>{investigations.length}</strong></div>
            <div><span>Potential cross-source patterns</span><strong>{campaigns.length}</strong></div>
            <div><span>High / critical sessions</span><strong>{highRiskInvestigations}</strong></div>
          </div>
          <p className="investigation-caveat">
            IP addresses and user agents are observable signals, not person identities. Risk scores are
            rule-based, not probabilities. Cross-source campaign matches are heuristic and not proof of
            a common operator. Request bodies and passwords are not captured, so intent is inferred from
            available request metadata and detection rules.
          </p>

          {attacks.length === 0 ? (
            <div className="empty-state">No attacks captured yet.</div>
          ) : (
            <>
              <div className="event-filters">
                <input
                  aria-label="Search events"
                  placeholder="Search path, source IP, or user agent"
                  value={eventSearch}
                  onChange={(event) => setEventSearch(event.target.value)}
                />
                <select
                  aria-label="Filter by classification"
                  value={attackTypeFilter}
                  onChange={(event) => setAttackTypeFilter(event.target.value)}
                >
                  <option value="ALL">All classifications</option>
                  {attackTypes.map((type) => <option key={type} value={type}>{type.replaceAll("_", " ")}</option>)}
                </select>
                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(event) => setSeverityFilter(event.target.value)}
                >
                  <option value="ALL">All severities</option>
                  {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((severity) => (
                    <option key={severity} value={severity}>{severity}</option>
                  ))}
                </select>
              </div>
              {visibleInvestigations.length === 0 ? (
                <div className="empty-state">No events match these filters.</div>
              ) : (
                <>
                  <p className="investigation-caveat">
                    Showing {Math.min(investigationLimit, visibleInvestigations.length)} of {visibleInvestigations.length} matching source sessions.
                  </p>
                  <div className="investigation-list">
                    {visibleInvestigations.slice(0, investigationLimit).map((investigation) => {
                      const timeline = getTimelineWindow(investigation);
                      const firstSignal = investigation.firstSignalIndex === null
                        ? null
                        : investigation.events[investigation.firstSignalIndex];

                      return (
                        <article className="investigation-card" key={investigation.id}>
                          <div className="investigation-card-header">
                            <div className="investigation-source">
                              <span className="investigation-eyebrow">
                                OBSERVED SOURCE{investigation.honeypotId ? ` · HONEYPOT ${investigation.honeypotId}` : ""}
                              </span>
                              <h3>{investigation.sourceIp}</h3>
                              <p title={investigation.userAgents.join("\n")}>
                                {investigation.userAgents.length > 1
                                  ? `${investigation.userAgents.length} user agents observed`
                                  : investigation.userAgents[0] || "User agent not reported"}
                              </p>
                              {investigation.userAgents.length > 1 && (
                                <details className="user-agent-details">
                                  <summary>View observed user agents</summary>
                                  <ul>
                                    {investigation.userAgents.map((userAgent) => (
                                      <li key={userAgent}>{userAgent}</li>
                                    ))}
                                  </ul>
                                </details>
                              )}
                            </div>
                            <div className="investigation-risk">
                              <span className={`severity severity-${investigation.severity.toLowerCase()}`}>
                                {investigation.severity}
                              </span>
                              <strong>{investigation.riskScore}/100</strong>
                              <small>highest rule-based score</small>
                            </div>
                          </div>

                          <div className="investigation-facts">
                            <div className="investigation-fact">
                              <span>Likely intent</span>
                              <strong>{investigation.primaryType.replaceAll("_", " ")}</strong>
                              <p>{getAttackIntent(investigation.primaryType)}</p>
                            </div>
                            <div className="investigation-fact">
                              <span>Observed sequence</span>
                              <strong>{investigation.events.length} requests</strong>
                              <p>
                                {firstSignal
                                  ? `${investigation.beforeFirstSignal} before and ${investigation.afterFirstSignal} after the first classified signal`
                                  : "No rule-matched attack signal; showing the first observed request"}
                              </p>
                            </div>
                            <div className="investigation-fact">
                              <span>Activity window</span>
                              <strong>{formatTimestamp(investigation.firstSeen)}</strong>
                              <p>Last observed {formatTimestamp(investigation.lastSeen)}</p>
                            </div>
                          </div>

                          <div className="investigation-analysis">
                            <section className="investigation-panel">
                              <h4>What this activity suggests</h4>
                              <ul>
                                {investigation.insights.map((insight) => <li key={insight}>{insight}</li>)}
                              </ul>
                            </section>
                            <section className="investigation-panel">
                              <h4>Recommended administrator actions</h4>
                              {investigation.recommendations.length ? (
                                <ul>
                                  {investigation.recommendations.map((recommendation) => (
                                    <li key={recommendation}>{recommendation}</li>
                                  ))}
                                </ul>
                              ) : (
                                <p>Review the request sequence and preserve relevant telemetry.</p>
                              )}
                            </section>
                          </div>

                          <section className="campaign-panel">
                            <h4>Campaign correlation</h4>
                            {investigation.relatedCampaigns.length ? (
                              <>
                                {investigation.relatedCampaigns.map((campaign) => (
                                  <div className="campaign-match" key={campaign.id}>
                                    <strong>Potentially related pattern · {campaign.eventCount} matching requests</strong>
                                    <p>
                                      {campaign.attackType.replaceAll("_", " ")} on {campaign.route}; observed
                                      sources: {campaign.sourceIps.join(", ")}.
                                    </p>
                                  </div>
                                ))}
                                <small>
                                  Match based on honeypot, method, route, detection type, user agent, and a
                                  30-minute window. This is a lead for review, not attribution.
                                </small>
                              </>
                            ) : (
                              <p>No matching multi-source pattern in the current event sample.</p>
                            )}
                          </section>

                          <details className="investigation-timeline">
                            <summary>
                              Activity timeline ({investigation.events.length} requests)
                              {firstSignal
                                ? ` · first classified signal: ${firstSignal.attackType}`
                                : " · no classified signal"}
                            </summary>
                            {timeline.omittedBefore > 0 && (
                              <p className="timeline-omitted">{timeline.omittedBefore} earlier requests omitted from this view.</p>
                            )}
                            <ol>
                              {timeline.events.map((attack) => {
                                const eventIndex = investigation.events.indexOf(attack);
                                const position = investigation.firstSignalIndex === null
                                  ? (eventIndex === 0 ? "FIRST OBSERVED" : "UNCLASSIFIED")
                                  : eventIndex === investigation.firstSignalIndex
                                    ? "FIRST CLASSIFIED SIGNAL"
                                    : eventIndex < investigation.firstSignalIndex
                                      ? "BEFORE FIRST SIGNAL"
                                      : "AFTER FIRST SIGNAL";
                                const type = attack.attackType || "UNCLASSIFIED";

                                return (
                                  <li className="timeline-event" key={attack.id}>
                                    <time>{formatTimestamp(attack.timestamp)}</time>
                                    <div className="timeline-event-body">
                                      <div className="timeline-event-heading">
                                        <span className={`severity severity-${(attack.severity || "low").toLowerCase()}`}>
                                          {type.replaceAll("_", " ")}
                                        </span>
                                        <span className="timeline-position">{position}</span>
                                      </div>
                                      <p className="timeline-path">
                                        <strong>{attack.method}</strong> {attack.path}
                                      </p>
                                      <small>
                                        HTTP {attack.statusCode ?? "—"} · {getAttackIntent(type)}
                                      </small>
                                      {attack.summary ? (
                                        <p className="timeline-summary">{attack.summary}</p>
                                      ) : (
                                        <button
                                          className="summary-button"
                                          onClick={() => summarizeAttack(attack.id)}
                                          disabled={summarizing !== null}
                                        >
                                          {summarizing === attack.id ? "Summarizing..." : "Summarize with local LLM"}
                                        </button>
                                      )}
                                    </div>
                                  </li>
                                );
                              })}
                            </ol>
                            {timeline.omittedAfter > 0 && (
                              <p className="timeline-omitted">{timeline.omittedAfter} later requests omitted from this view.</p>
                            )}
                          </details>
                        </article>
                      );
                    })}
                  </div>
                  {visibleInvestigations.length > investigationLimit && (
                    <button
                      className="more-investigations-button"
                      onClick={() => setInvestigationLimit((limit) => limit + 12)}
                    >
                      Show 12 more investigations
                    </button>
                  )}
                </>
              )}
            </>
          )}
        </section>
      </main>

      {showWizard && (
        <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !deploying && setShowWizard(false)}>
          <form className="wizard" onSubmit={createAndDeploy}>
            <div className="wizard-header">
              <div>
                <span className="eyebrow">SECURIGEN / CREATE</span>
                <h2>Deploy a Honeypot</h2>
                <p>Choose a fixed deception profile for the safe simulation server.</p>
              </div>
              <button type="button" className="close-button" onClick={() => setShowWizard(false)} disabled={deploying}>×</button>
            </div>

            <label>
              Honeypot name
              <input
                autoFocus
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g. Web-Server-01"
              />
            </label>

            <label>
              Backend
              <select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                <option value="WEB">WEB — Node.js / Express</option>
              </select>
            </label>

            <label>
              Vulnerability simulation
              <select
                value={form.vulnerabilityId}
                onChange={(e) => setForm({ ...form, vulnerabilityId: e.target.value })}
              >
                {vulnerabilities.map((vulnerability) => (
                  <option key={vulnerability.id} value={vulnerability.id}>
                    {vulnerability.cveId} — {vulnerability.name}
                  </option>
                ))}
              </select>
            </label>

            {form.vulnerabilityId && (
              <div className="vulnerability-preview">
                {(() => {
                  const selected = vulnerabilities.find((v) => v.id === form.vulnerabilityId);
                  if (!selected) return null;
                  return (
                    <>
                      <div className="preview-top">
                        <strong>{selected.cveId}</strong>
                        <span>{selected.severity}</span>
                      </div>
                      <p>{selected.description}</p>
                    </>
                  );
                })()}
              </div>
            )}

            <div className="wizard-actions">
              <button type="button" className="secondary-button" onClick={() => setShowWizard(false)} disabled={deploying}>Cancel</button>
              <button type="submit" className="primary-button" disabled={deploying || vulnerabilities.length === 0}>
                {deploying ? "Generating & Deploying..." : "Generate & Deploy"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

export default App;
