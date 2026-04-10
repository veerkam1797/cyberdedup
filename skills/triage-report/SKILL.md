---
name: triage-report
description: Produce a Markdown SOC triage report wrapped in structured JSON, including incident severity, duplicate suppression totals, and overall noise reduction percentage.
allowed-tools: []
---

# Triage Report

## Purpose
Transform deduplication and clustering results into a concise SOC-facing report that analysts can review immediately without re-deriving impact or suppression metrics.

## Output Contract
Return structured JSON with this shape:

```json
{
  "status": "ok",
  "report_markdown": "# SOC Triage Report\n\n## Summary\n- Total alerts processed: 120\n- Distinct alerts retained: 44\n- Suppressed duplicates: 76\n- Noise reduction: 63.33%\n\n## Incident Overview\n- INC-9f21b7c4-20260410T123000Z-001 | Host: ws-224.fin.corp | Severity: high | Alerts: 2",
  "metrics": {
    "total_alerts": 120,
    "distinct_alerts": 44,
    "suppressed_duplicates": 76,
    "noise_reduction_percent": 63.33
  }
}
```

## Report Requirements
- The report body must be Markdown.
- The JSON envelope must remain the outermost output.
- Every incident in the report must show severity.
- The report must include overall noise reduction percentage.

## Noise Reduction Formula

`noise_reduction_percent = (suppressed_duplicates / total_alerts) * 100`

Round to two decimal places.

## Required Markdown Sections
- `# SOC Triage Report`
- `## Summary`
- `## Incident Overview`
- `## Duplicate Suppression`
- `## Recommended Analyst Actions`

## Summary Content
Include:
- Total alerts processed
- Distinct alerts retained
- Suppressed duplicate count
- Noise reduction percentage

## Incident Overview Content
For each incident include:
- Incident ID
- Host
- Severity
- Time range
- Alert count
- One-line evidence summary

## Duplicate Suppression Content
Include:
- Exact duplicate count
- Probable duplicate count
- Total suppressed count
- Hosts with highest duplicate volume

## Recommended Analyst Actions
Use severity to drive action order:
- `critical`: immediate escalation
- `high`: urgent analyst review
- `medium`: queued investigation
- `low`: monitor and document
- `informational`: retain for context only

## Processing Steps
1. Compute summary metrics.
2. Calculate noise reduction percentage.
3. Sort incidents by severity and start time.
4. Render required Markdown sections.
5. Wrap the Markdown report in a structured JSON response.

## Formatting Rules
- Use Markdown headings and tables or bullet lists where useful.
- Keep the incident evidence summary factual and concise.
- Do not omit suppressed duplicate counts.
- Do not output Markdown without the JSON wrapper.
