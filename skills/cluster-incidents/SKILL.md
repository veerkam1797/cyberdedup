---
name: cluster-incidents
description: Group deduplicated alerts into incident clusters using a strict host boundary, rolling time-window logic, and deterministic incident identifier generation.
allowed-tools: []
---

# Cluster Incidents

## Purpose
Create coherent incident groupings from distinct or probable-duplicate alerts while preserving host isolation and temporal context.

## Output Contract
Return structured JSON with this shape:

```json
{
  "status": "ok",
  "incidents": [
    {
      "incident_id": "INC-9f21b7c4-20260410T123000Z-001",
      "host": "ws-224.fin.corp",
      "start_time": "2026-04-10T12:30:00Z",
      "end_time": "2026-04-10T13:05:00Z",
      "severity": "high",
      "alert_ids": [
        "A-1001",
        "A-1004"
      ],
      "alert_count": 2
    }
  ]
}
```

## Host Boundary
- Clustering is strictly host-bound.
- Alerts from different hosts must never be placed in the same incident.
- Shared IPs, users, hashes, or rules do not override the host boundary.

## Time Window Logic
- Sort alerts by normalized timestamp ascending within each host.
- Start a new incident cluster with the earliest unassigned alert.
- Add subsequent alerts to the open cluster when the timestamp delta from the most recent cluster event is 30 minutes or less.
- Close the cluster when the next alert occurs more than 30 minutes after the most recent cluster event.

## Severity Rollup
Assign incident severity from the highest alert severity present:
- `critical` overrides all
- `high` overrides `medium`, `low`, and `informational`
- `medium` overrides `low` and `informational`
- `low` overrides `informational`

## Incident ID Generation
Generate deterministic incident IDs as:

`INC-{host_sha256_8}-{first_seen_utc_compact}-{sequence}`

Rules:
- `host_sha256_8` is the first 8 lowercase hexadecimal characters of the SHA-256 hash of the normalized host.
- `first_seen_utc_compact` uses `YYYYMMDDTHHMMSSZ`.
- `sequence` is a three-digit counter per host per first-seen timestamp group starting at `001`.

## Processing Steps
1. Partition alerts by normalized host.
2. Sort each host partition by timestamp.
3. Walk the sorted alerts and open or close clusters based on the 30-minute rolling window.
4. Roll up severity from member alerts.
5. Generate deterministic incident IDs.
6. Emit structured JSON with incidents and member alert references.

## Required Incident Fields
- `incident_id`
- `host`
- `start_time`
- `end_time`
- `severity`
- `alert_ids`
- `alert_count`

## Guardrails
- Never merge across hosts.
- Never omit member alert IDs.
- Never generate non-deterministic incident IDs.
- Never use free-form prose as the only output.
