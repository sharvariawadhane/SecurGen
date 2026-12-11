# SecuriGen

SecuriGen is a defensive, Docker-based web honeypot prototype. It uses deterministic decoy profiles, records structured request metadata, classifies common probe patterns with transparent rules, and optionally summarizes individual events with a local Ollama model.

The Recent Attacks view groups the latest 200 events into source sessions and presents observed IP/user-agent signals, rule-matched intent and risk, request chronology, administrator recommendations, and evidence-based observations. Cross-source campaign links are heuristic matches on the same honeypot, detection type, method, route, and user agent within 30 minutes; they are leads for review, not attribution.

## Local requirements

- Java 21
- Embedded H2 for local development (or MySQL/MariaDB if configured)
- Docker Desktop with the Docker Engine running
- Node.js 22 or newer and npm
- Ollama and the configured model only if LLM summaries are needed

The backend listens on loopback. Honeypot containers deployed through the dashboard publish ports on loopback, use non-root users, drop Linux capabilities, and have read-only filesystems and CPU/memory limits. The optional public tunnel stack below exposes only its dedicated deterministic honeypot, not the dashboard or backend.

## Run locally

The default configuration uses a persistent embedded H2 database under `backend/data`, so no database installation or password is required. To use MySQL/MariaDB instead, set connection values in the environment:

```powershell
$env:DB_URL = "jdbc:mysql://localhost:3306/securigen"
$env:DB_USERNAME = "root"
$env:DB_PASSWORD = "<your local database password>"
$env:NGROK_AUTHTOKEN = "<your dedicated ngrok authtoken>"
```

For the Spring backend, a root `.env` file is also loaded when the backend is started from its directory. Keep the real token only in `.env`; `.env.example` is a placeholder template.

Start the backend from its directory so it can find the checked-in honeypot template:

```powershell
cd backend
.\mvnw.cmd spring-boot:run
```

In another terminal:

```powershell
cd frontend
npm ci
npm run dev
```

The dashboard is available at `http://localhost:5173`. Docker must be running to deploy a honeypot or ingest its Docker logs. With `NGROK_AUTHTOKEN` set, clicking **Deploy & expose** also starts a per-honeypot ngrok container and displays its public decoy URL. The dashboard and backend remain bound to loopback; only the decoy is public. Without the token, deployment remains local-only. For local LLM summaries, start Ollama and pull the configured model (by default, `ollama pull llama3.2:latest`). The summary button uses the endpoint and model configured by `OLLAMA_BASE_URL` and `OLLAMA_MODEL`; summaries are advisory and do not execute actions.

## Verification

```powershell
cd backend
.\mvnw.cmd test

cd ..\backend\honeypots\web
npm ci
npm test
npm audit --omit=dev

cd ..\..\..\frontend
npm ci
npm run build
npm run lint
```

The backend classifier test evaluates 20 labeled, synthetic requests and prints accuracy, macro precision/recall/F1, a confusion matrix, and local rule throughput. A second test measures a 100-event Docker-log-to-H2 persistence path with Docker logs mocked. These are regression/performance baselines, not evidence of real-world detection accuracy or production throughput; they exclude a live LLM, real Docker CLI latency, and MySQL. Collect a separately labeled test set and benchmark the complete deployment before reporting research results or considering public exposure.

## Safety and data handling

- Honeypots simulate decoy routes and never perform the dangerous operation associated with a probe.
- Request bodies are discarded, not recorded. Sensitive query parameter values are redacted before logging.
- Do not expose the dashboard, backend API, database, or Docker Engine to the internet.
- The standalone ngrok stack attaches the honeypot only to an internal Docker network, with no published host port, mounts, database settings, or Docker socket. Only the ngrok agent is also attached to an outbound network; it is the honeypot's only network peer. The honeypot has a global limit of 120 requests per minute, a 16 KiB request-body cap, bounded logs, and CPU, memory, and process limits.
- To expose only this decoy, copy `.env.example` to `.env`, replace the placeholder with your ngrok authtoken, then run `docker compose -f docker-compose.ngrok.yml up --build -d`. `.env` is ignored by Git. The default profile is `SIM-CVE-2021-44228`; override `HONEYPOT_PROFILE` to select another checked-in profile. View the assigned URL with `docker compose -f docker-compose.ngrok.yml logs ngrok`, and stop public access with `docker compose -f docker-compose.ngrok.yml down`.
- Do not expose the dashboard, backend API, database, or Docker Engine to the internet. Use a dedicated ngrok account/token for this pilot, monitor traffic and log retention, and stop the stack when collection is complete.
