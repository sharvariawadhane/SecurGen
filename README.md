# SecuriGen

SecuriGen is a defensive, Docker-based web honeypot prototype. It uses deterministic decoy profiles, records structured request metadata, classifies common probe patterns with transparent rules, and optionally summarizes individual events with a local Ollama model.

## Local requirements

- Java 21
- MySQL with a `securigen` database
- Docker Desktop with the Docker Engine running
- Node.js 22 or newer and npm
- Ollama and the configured model only if LLM summaries are needed

The backend listens on loopback. Honeypot containers also publish their ports on loopback, use non-root users, drop Linux capabilities, and have read-only filesystems and CPU/memory limits. No public tunnel is configured.

## Run locally

Set database connection values in the environment rather than in source files:

```powershell
$env:DB_URL = "jdbc:mysql://localhost:3306/securigen"
$env:DB_USERNAME = "root"
$env:DB_PASSWORD = "<your local database password>"
```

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

The dashboard is available at `http://localhost:5173`. Docker must be running to deploy a honeypot or ingest its Docker logs. For local LLM summaries, start Ollama and pull the configured model (by default, `ollama pull llama3.2:latest`). The summary button uses the endpoint and model configured by `OLLAMA_BASE_URL` and `OLLAMA_MODEL`; summaries are advisory and do not execute actions.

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
- Before any future public pilot, review host egress controls, trusted proxy/source-IP handling, retention/privacy requirements, and incident response procedures.
