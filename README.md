# cyberdedup

## Problem Statement
Security operations centers lose time to alert fatigue. In mature SOC environments, 60-80% of queued alerts are duplicates, retries, or near-duplicates describing the same underlying activity. That duplication slows triage, inflates ticket counts, obscures real incidents, and forces analysts to spend time re-reading evidence that should have been consolidated once.

`cyberdedup` reduces that noise by normalizing alerts, detecting exact and fuzzy duplicates, enforcing host-bound incident clustering, and producing incident-ready outputs for Tier-1 analysts and clawless HTTP integrations.

## Quick Start

### Prerequisites
- Node.js 18+

### Run the CLI on the bundled sample set
```bash
node src/index.js --batch examples/sample-alerts.json
node src/index.js --incidents
node src/index.js --report
```

### Run the clawless server
```bash
node clawless/server.js
```

### Process one alert directly from the shell
```bash
node src/index.js --alert "{\"alertId\":\"demo-1\",\"source\":\"sentinel\",\"severity\":\"high\",\"category\":\"authentication brute force\",\"title\":\"Repeated failed VPN logins\",\"description\":\"VPN login failures for svc-admin\",\"host\":\"vpn-gateway-01.corp\",\"timestamp\":\"2026-04-10T11:00:00Z\"}"
```

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DEDUP_THRESHOLD` | `0.95` | Minimum TF-IDF cosine similarity score required for category-based fuzzy duplicate matching. |
| `CLUSTER_WINDOW_MS` | `1800000` | Host-bound incident merge window in milliseconds. Alerts within this rolling window join the same incident. |
| `STORE_PATH` | `./data` | Directory used for append-only JSONL storage of alerts, incidents, and feedback. |
| `PORT` | `3000` | Port used by `clawless/server.js`. |

## ASCII Pipeline Diagram
```text
                +------------------+
incoming alert  |  normalize alert |
--------------> | source/severity  |
                | host/timestamp   |
                +---------+--------+
                          |
                          v
                +------------------+
                | SHA-256          |
                | fingerprint      |
                +---------+--------+
                          |
             exact match? | yes
                          v
                +------------------+
                | exact duplicate  |
                | confidence 0.95+ |
                +---------+--------+
                          |
                          | no
                          v
                +------------------+
                | TF-IDF cosine    |
                | fuzzy similarity |
                +---------+--------+
                          |
                          v
                +------------------+
                | host-bound       |
                | incident cluster |
                +---------+--------+
                          |
                          v
                +------------------+
                | JSON output      |
                | report / API     |
                +------------------+
```

## Skills

| Skill | Purpose |
| --- | --- |
| `ingest-alert` | Normalize alerts from Splunk, Elastic, Sentinel, and CrowdStrike into a canonical schema with required host and timestamp validation. |
| `deduplicate` | Perform two-pass duplicate detection with SHA-256 fingerprinting and TF-IDF cosine similarity scoring. |
| `cluster-incidents` | Group alerts into incidents using a strict host boundary and rolling time window logic. |
| `triage-report` | Generate Markdown SOC triage output wrapped in structured JSON metrics. |
| `feedback-loop` | Record analyst corrections using append-only feedback entries for merge, split, false positive, and confirmed outcomes. |

## Project Layout
```text
src/
  agent.js
  alert-store.js
  dedup-engine.js
  fingerprint.js
  similarity.js
  index.js
clawless/
  server.js
examples/
  sample-alerts.json
skills/
tools/
```

## Clawless Deployment Steps
1. Ensure Node.js 18+ is available.
2. Set the storage and runtime environment variables if you want non-default behavior.
3. Start the HTTP server with `node clawless/server.js`.
4. Verify readiness with `curl http://localhost:3000/health`.
5. Send alerts to `POST /ingest` and analyst decisions to `POST /feedback`.

Example:
```bash
export PORT=3000
export STORE_PATH=./data
export DEDUP_THRESHOLD=0.95
export CLUSTER_WINDOW_MS=1800000
node clawless/server.js
```

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Liveness check with JSON response. |
| `POST` | `/ingest` | Ingest a single alert object or an array of alerts. |
| `POST` | `/feedback` | Append analyst feedback for merge, split, false positive, or confirmed outcomes. |
| `GET` | `/incidents` | Return the current incident list from append-only storage. |

## curl Examples

### Health Check
```bash
curl -s http://localhost:3000/health
```

### Ingest the bundled sample batch
```bash
curl -s \
  -X POST http://localhost:3000/ingest \
  -H "Content-Type: application/json" \
  --data @examples/sample-alerts.json
```

### Ingest one alert
```bash
curl -s \
  -X POST http://localhost:3000/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "alertId": "bf-live-001",
    "source": "sentinel",
    "severity": "high",
    "category": "authentication brute force",
    "title": "Multiple failed VPN logins for svc-admin",
    "description": "Repeated VPN authentication failures detected for svc-admin from 203.0.113.77.",
    "host": "vpn-gateway-01.corp",
    "timestamp": "2026-04-10T11:05:00Z",
    "user": "svc-admin",
    "processName": "vpn-authd",
    "commandLine": "vpn-authd --mode login",
    "srcIp": "203.0.113.77",
    "dstIp": "10.10.1.10"
  }'
```

### List incidents
```bash
curl -s http://localhost:3000/incidents
```

### Submit analyst feedback
```bash
curl -s \
  -X POST http://localhost:3000/feedback \
  -H "Content-Type: application/json" \
  -d '{
    "action": "confirmed",
    "targets": ["INC-6b52d35f-20260410T090000Z-001"],
    "reason": "Credential attack confirmed after VPN logs and firewall telemetry review.",
    "actor": "tier1-analyst",
    "evidenceRefs": ["bf-0001", "bf-0002", "bf-0003"]
  }'
```

## Example Dataset
`examples/sample-alerts.json` contains exactly five alerts organized into two host-bound incidents:
- Three authentication brute-force alerts on `vpn-gateway-01.corp`
- Two lateral movement alerts on `srv-file-22.corp`

Run them through the CLI:
```bash
node src/index.js --batch examples/sample-alerts.json
```

## Storage Model
- Alerts are stored in append-only JSONL at `alerts.jsonl`
- Incidents are stored in append-only JSONL at `incidents.jsonl`
- Feedback entries are stored in append-only JSONL at `feedback.jsonl`
- In-memory `Map` indexes provide O(1) lookup by alert ID, incident ID, and fingerprint
- Every write is followed by `fsync` to reduce loss on abrupt process termination

## Architecture Decisions

### Why TF-IDF cosine similarity
- TF-IDF is deterministic and fully local.
- It does not require network calls, embeddings, vector databases, or external dependencies.
- It works well for alert titles, rule names, process names, and command lines where important terms repeat predictably.
- It is fast enough for WebContainer and lightweight Node.js environments.
- It keeps the duplicate decision explainable because similarity comes from shared weighted tokens rather than opaque model embeddings.

### Why SHA-256 fingerprinting first
- Exact duplicates should be eliminated cheaply before fuzzy matching.
- Fingerprints provide stable, auditable evidence for identical alerts.
- The first pass reduces the candidate set for the more expensive similarity pass.

### Why strict host-bound clustering
- Host boundaries reduce false merges across unrelated systems.
- SOC analysts usually triage incidents per endpoint or asset first.
- The design preserves a conservative incident model and only groups alerts sharing the same normalized host.

### Why append-only JSONL storage
- JSONL is easy to inspect, replay, and move across local environments.
- Append-only logs preserve traceability for auditing and analyst review.
- The storage model remains compatible with local Node.js runtimes and browser-backed WebContainers.

## Feedback Workflow
- `split` separates an over-clustered incident
- `merge` combines related incidents after analyst confirmation
- `false_positive` suppresses benign activity with audit history
- `confirmed` marks validated malicious activity without rewriting prior records

## Current Runtime Characteristics
- ESM-only modules
- Node.js 18+ compatible
- No external dependencies
- WebContainer-compatible HTTP server
- JSON responses across CLI and server workflows
