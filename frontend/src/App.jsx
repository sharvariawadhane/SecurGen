import { useEffect, useState } from "react";
import "./App.css";

const API = import.meta.env.VITE_API_BASE_URL || "http://localhost:8080/api";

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

  const sequencesById = new Map();
  attacks.forEach((attack) => {
    const key = attack.sessionId || `${attack.honeypotId}-${attack.sourceIp}`;
    if (!sequencesById.has(key)) sequencesById.set(key, []);
    sequencesById.get(key).push(attack);
  });
  const sequences = Array.from(sequencesById.entries())
    .map(([id, events]) => ({
      id,
      events: events.slice().sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp)),
    }))
    .sort((a, b) => new Date(b.events[b.events.length - 1]?.timestamp) - new Date(a.events[a.events.length - 1]?.timestamp))
    .slice(0, 5);
  const visibleAttacks = attacks.filter((attack) => {
    const search = eventSearch.trim().toLowerCase();
    const matchesSearch = !search || [attack.path, attack.sourceIp, attack.userAgent]
      .some((value) => value?.toLowerCase().includes(search));
    const matchesType = attackTypeFilter === "ALL" || attack.attackType === attackTypeFilter;
    const matchesSeverity = severityFilter === "ALL" || attack.severity === severityFilter;
    return matchesSearch && matchesType && matchesSeverity;
  });
  const attackTypes = Array.from(new Set(attacks.map((attack) => attack.attackType).filter(Boolean))).sort();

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
              <h2>Attacker Sequences</h2>
              <p>Requests grouped by source and 30-minute activity window</p>
            </div>
          </div>
          {sequences.length === 0 ? (
            <div className="empty-state">Sequences will appear when honeypot events are captured.</div>
          ) : (
            <div className="sequence-grid">
              {sequences.map((sequence) => {
                const latest = sequence.events[sequence.events.length - 1];
                return (
                  <article className="sequence-card" key={sequence.id}>
                    <div className="sequence-heading">
                      <strong>{latest.sourceIp || "Unknown source"}</strong>
                      <span>{sequence.events.length} event{sequence.events.length === 1 ? "" : "s"}</span>
                    </div>
                    <ol>
                      {sequence.events.slice(-5).map((event) => (
                        <li key={event.id}>
                          <span className={`severity severity-${(event.severity || "low").toLowerCase()}`}>
                            {event.attackType || "UNCLASSIFIED"}
                          </span>
                          <span>{event.path}</span>
                        </li>
                      ))}
                    </ol>
                  </article>
                );
              })}
            </div>
          )}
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

                  <button
                    className="deploy-button"
                    onClick={() => deployHoneypot(honeypot.id)}
                    disabled={deploying || honeypot.status === "RUNNING"}
                  >
                    {honeypot.status === "RUNNING" ? "Running" : deploying ? "Deploying..." : "Deploy & expose"}
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="section">
          <div className="section-header">
            <div>
              <h2>Recent Attacks</h2>
              <p>Activity captured by your honeypots</p>
            </div>
          </div>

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
                  {attackTypes.map((type) => <option key={type} value={type}>{type}</option>)}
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
              {visibleAttacks.length === 0 ? (
                <div className="empty-state">No events match these filters.</div>
              ) : (
                <div className="attack-table">
                  <div className="attack-row attack-header">
                    <span>Type / Risk</span><span>Request</span><span>Source IP</span><span>Status</span><span>Time / Analysis</span>
                  </div>
                  {visibleAttacks.slice(0, 20).map((attack) => (
                    <div className="attack-row" key={attack.id}>
                      <span>
                        <span className={`severity severity-${(attack.severity || "low").toLowerCase()}`}>
                          {attack.attackType || "UNCLASSIFIED"}
                        </span>
                        <strong className="risk-score">{attack.riskScore ?? 0}/100</strong>
                      </span>
                      <span className="path"><strong>{attack.method}</strong> {attack.path}</span>
                      <span>{attack.sourceIp}</span>
                      <span className={attack.statusCode >= 400 ? "status-danger" : "status-success"}>
                        {attack.statusCode || "—"}
                      </span>
                      <span className="event-analysis">
                        <time>{attack.timestamp ? new Date(attack.timestamp).toLocaleString() : "—"}</time>
                        {attack.summary ? (
                          <small>{attack.summary}</small>
                        ) : (
                          <button
                            className="summary-button"
                            onClick={() => summarizeAttack(attack.id)}
                            disabled={summarizing !== null}
                          >
                            {summarizing === attack.id ? "Summarizing..." : "Summarize with LLM"}
                          </button>
                        )}
                        {attack.recommendation && <small className="recommendation">{attack.recommendation}</small>}
                      </span>
                    </div>
                  ))}
                </div>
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
