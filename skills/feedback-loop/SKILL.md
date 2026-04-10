---
name: feedback-loop
description: Accept analyst corrections for split, merge, false_positive, and confirmed outcomes using an append-only correction ledger that preserves historical traceability.
allowed-tools: []
---

# Feedback Loop

## Purpose
Capture analyst corrections after triage so future deduplication and clustering decisions improve without rewriting prior history.

## Supported Actions
- `split`
- `merge`
- `false_positive`
- `confirmed`

## Append-Only Model
- Corrections are never edited or deleted after they are written.
- New analyst decisions are appended as new ledger entries.
- Current state is derived by replaying the correction ledger in timestamp order.
- Historical outputs remain traceable to the exact sequence of corrections that produced the present view.

## Output Contract
Return structured JSON with this shape:

```json
{
  "status": "accepted",
  "correction_entry": {
    "correction_id": "CORR-20260410T131500Z-0001",
    "action": "merge",
    "timestamp": "2026-04-10T13:15:00Z",
    "actor": "analyst",
    "targets": [
      "INC-9f21b7c4-20260410T123000Z-001",
      "INC-9f21b7c4-20260410T124500Z-002"
    ],
    "resulting_state": "merged",
    "reason": "Same malware execution chain on the same host",
    "evidence_refs": [
      "A-1001",
      "A-1004",
      "A-1007"
    ]
  }
}
```

## Action Semantics

### split
- Use when one incident improperly combines separate activities.
- `targets` must contain exactly one source incident.
- The correction entry must include `child_groups`, each containing the alert IDs assigned to a new incident branch.
- Resulting state is `split`.

### merge
- Use when multiple incidents describe the same underlying activity on the same host.
- `targets` must contain two or more incident IDs.
- Resulting state is `merged`.
- Preserve all original incident IDs in the correction record.

### false_positive
- Use when an alert or incident is benign.
- `targets` may contain alert IDs or incident IDs.
- Resulting state is `suppressed_false_positive`.

### confirmed
- Use when an alert or incident is validated as true malicious activity.
- `targets` may contain alert IDs or incident IDs.
- Resulting state is `confirmed_malicious`.

## Correction Entry Requirements
- `correction_id`
- `action`
- `timestamp`
- `actor`
- `targets`
- `resulting_state`
- `reason`
- `evidence_refs`

## Correction ID Generation
Generate correction IDs as:

`CORR-{timestamp_utc_compact}-{sequence}`

Rules:
- `timestamp_utc_compact` uses `YYYYMMDDTHHMMSSZ`
- `sequence` is a four-digit counter starting at `0001` for each timestamp second

## Processing Steps
1. Validate that the requested action is one of the supported actions.
2. Validate target cardinality for the action type.
3. Preserve original target identifiers without mutation.
4. Create a new correction ledger entry.
5. Append the entry to the ledger.
6. Recompute derived state by replaying all ledger entries in order.
7. Emit structured JSON with the appended correction entry.

## Guardrails
- Never rewrite or delete earlier corrections.
- Never mutate original incident or alert IDs inside historical entries.
- Never accept `merge` across different hosts without separate evidence that the host boundary is intentionally being overridden by an analyst decision.
- Never return prose-only output.
