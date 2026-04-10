---
name: deduplicate
description: Detect exact and probable duplicate alerts using a two-pass method built on SHA-256 fingerprints followed by TF-IDF cosine similarity, and emit a confidence-scored structured JSON decision.
allowed-tools: []
---

# Deduplicate

## Purpose
Reduce SOC alert noise by separating exact duplicates, probable duplicates, and distinct alerts without losing evidence or traceability.

## Output Contract
Return structured JSON with this shape:

```json
{
  "status": "ok",
  "deduplication_result": {
    "decision": "exact_duplicate",
    "confidence_score": 0.99,
    "primary_alert_id": "A-1001",
    "candidate_alert_id": "A-0988",
    "matched_on": [
      "fingerprint",
      "host",
      "rule_name",
      "timestamp_bucket"
    ],
    "evidence": {
      "host_equal": true,
      "rule_equal": true,
      "severity_equal": true,
      "time_delta_seconds": 18,
      "cosine_similarity": 1.0
    }
  }
}
```

## Candidate Scope
- Compare alerts only within the same normalized host.
- Never mark alerts on different hosts as duplicates.
- Prefer candidate alerts from the same source product first.
- Restrict candidate lookup to a 24-hour window for exact deduplication and a 6-hour window for probable deduplication.

## Pass 1: SHA-256 Fingerprint

### Fingerprint Construction
Build a deterministic fingerprint string from these normalized fields in order:
- `host`
- `rule_name`
- `title`
- `severity`
- `process_name`
- `command_line`
- `src_ip`
- `dst_ip`
- `file_hash_sha256`
- `timestamp_bucket_5m`

Join the normalized values with `|`, lowercase them, collapse internal whitespace, and hash the resulting string with SHA-256.

### Pass 1 Decision
- If two alerts on the same host share the same SHA-256 fingerprint, mark them as `exact_duplicate`.
- Set `confidence_score` to `0.99` when the fingerprint matches and the absolute timestamp delta is 300 seconds or less.
- Set `confidence_score` to `0.95` when the fingerprint matches and the absolute timestamp delta is between 301 and 3600 seconds.

## Pass 2: TF-IDF Cosine Similarity

### Text Corpus
Create a comparison document from:
- `title`
- `description`
- `rule_name`
- `process_name`
- `command_line`

Normalize text to lowercase, strip punctuation, and remove duplicate whitespace before vectorization.

### Similarity Thresholds
- `cosine_similarity >= 0.95` and same host and same rule name: `probable_duplicate`
- `cosine_similarity >= 0.90` and same host and same process name and time delta <= 900 seconds: `probable_duplicate`
- `cosine_similarity < 0.90`: `distinct`

### Confidence Scoring
Start with cosine similarity as the base score, then apply adjustments:
- Add `0.03` when `rule_name` matches exactly.
- Add `0.02` when `process_name` matches exactly.
- Add `0.02` when `file_hash_sha256` matches exactly.
- Subtract `0.05` when severities differ by more than one level.
- Subtract `0.10` when timestamps differ by more than 3600 seconds.

Clamp the final score to the `0.00-0.99` range for pass 2 decisions.

## Decision Labels
- `exact_duplicate`
- `probable_duplicate`
- `distinct`

## Required Evidence Fields
Every decision must include:
- `host_equal`
- `rule_equal`
- `severity_equal`
- `time_delta_seconds`
- `cosine_similarity`

## Processing Steps
1. Reject any candidate alert on a different host.
2. Generate the SHA-256 fingerprint for the incoming alert and each candidate.
3. Apply pass 1 exact-match logic.
4. If pass 1 does not match, build the TF-IDF documents.
5. Compute cosine similarity.
6. Apply threshold and score logic.
7. Emit a structured JSON decision with evidence.

## Guardrails
- Never collapse alerts solely on matching severity.
- Never drop the candidate or primary alert identifiers.
- Never return prose-only output.
- If evidence is mixed, prefer `distinct` over aggressive deduplication.
