---
name: ingest-alert
description: Normalize inbound SOC alerts from Splunk, Elastic, Microsoft Sentinel, and CrowdStrike into a canonical cyberdedup alert record and reject alerts missing required host or timestamp fields.
allowed-tools: []
---

# Ingest Alert

## Purpose
Convert heterogeneous alert payloads into one canonical alert object that downstream deduplication and clustering logic can consume safely and consistently.

## Supported Sources
- Splunk
- Elastic
- Microsoft Sentinel
- CrowdStrike

## Required Fields
- `host`
- `timestamp`

An alert is invalid if either required field is missing, empty, or not normalizable.

## Canonical Output Contract
Return a structured JSON object with this shape:

```json
{
  "status": "accepted",
  "source_platform": "splunk",
  "normalized_alert": {
    "alert_id": "splunk-sid-2f8ac4",
    "title": "Suspicious PowerShell Execution",
    "description": "PowerShell launched with encoded command on workstation ws-224.fin.corp",
    "host": "ws-224.fin.corp",
    "timestamp": "2026-04-10T12:30:15Z",
    "severity": "high",
    "vendor": "Splunk",
    "product": "Enterprise Security",
    "rule_name": "Encoded PowerShell Detection",
    "user": "jdoe",
    "process_name": "powershell.exe",
    "command_line": "powershell.exe -enc SQBtAHAAbwByAHQAYQBuAHQAIABjAG8AbQBtAGEAbgBkAA==",
    "src_ip": "10.14.22.5",
    "dst_ip": "185.88.10.44",
    "file_hash_sha256": "b1d55f1a5c3a4d7187f9a2fb8f4a56d2a8c7d30c15768e7f9dc594eb7e24a5c1",
    "raw_reference": "index=notable sid=splunk-sid-2f8ac4"
  },
  "validation": {
    "required_fields_present": true,
    "errors": []
  }
}
```

If validation fails, return:

```json
{
  "status": "rejected",
  "source_platform": "elastic",
  "normalized_alert": null,
  "validation": {
    "required_fields_present": false,
    "errors": [
      "missing host",
      "invalid timestamp"
    ]
  }
}
```

## Normalization Rules

### Source Detection
- Treat payloads containing Splunk fields such as `_time`, `sourcetype`, or `source` as `splunk`.
- Treat payloads containing Elastic fields such as `@timestamp`, `event`, or `host.name` as `elastic`.
- Treat payloads containing Sentinel fields such as `TimeGenerated`, `SystemAlertId`, `AlertName`, or `ProductName` as `sentinel`.
- Treat payloads containing CrowdStrike fields such as `device.hostname`, `behaviors`, `DetectId`, or `cid` as `crowdstrike`.

### Field Mapping

#### Splunk
- `alert_id`: `sid`, then `search_id`, then `result_id`
- `title`: `rule_name`, then `signature`, then `name`
- `description`: `description`, then `message`
- `host`: `host`
- `timestamp`: `_time`
- `severity`: `severity`, then `urgency`
- `vendor`: `vendor`
- `product`: `source`
- `rule_name`: `savedsearch_name`, then `rule_name`
- `user`: `user`, then `src_user`
- `process_name`: `process_name`, then `process`
- `command_line`: `process_exec`, then `CommandLine`
- `src_ip`: `src`, then `src_ip`
- `dst_ip`: `dest`, then `dest_ip`
- `file_hash_sha256`: `sha256`

#### Elastic
- `alert_id`: `_id`, then `event.id`, then `kibana.alert.uuid`
- `title`: `kibana.alert.rule.name`, then `signal.rule.name`, then `event.action`
- `description`: `message`
- `host`: `host.name`
- `timestamp`: `@timestamp`
- `severity`: `event.severity`, then `kibana.alert.severity`
- `vendor`: `observer.vendor`, then `agent.type`
- `product`: `event.module`, then `event.dataset`
- `rule_name`: `kibana.alert.rule.name`, then `signal.rule.name`
- `user`: `user.name`
- `process_name`: `process.name`
- `command_line`: `process.command_line`
- `src_ip`: `source.ip`
- `dst_ip`: `destination.ip`
- `file_hash_sha256`: `file.hash.sha256`

#### Microsoft Sentinel
- `alert_id`: `SystemAlertId`
- `title`: `AlertName`
- `description`: `Description`
- `host`: `HostName`, then `CompromisedEntity`
- `timestamp`: `TimeGenerated`
- `severity`: `AlertSeverity`, then `Severity`
- `vendor`: `VendorName`
- `product`: `ProductName`
- `rule_name`: `AlertType`, then `AlertName`
- `user`: `AccountName`
- `process_name`: `ProcessName`
- `command_line`: `CommandLine`
- `src_ip`: `SourceIP`
- `dst_ip`: `DestinationIP`
- `file_hash_sha256`: `FileHash`

#### CrowdStrike
- `alert_id`: `DetectId`, then `id`
- `title`: `behaviors[0].tactic`, then `name`, then `scenario`
- `description`: `description`, then `behaviors[0].description`
- `host`: `device.hostname`
- `timestamp`: `timestamp`, then `created_timestamp`
- `severity`: `severity`, then `max_severity`
- `vendor`: `"CrowdStrike"`
- `product`: `product`, then `"Falcon"`
- `rule_name`: `behaviors[0].technique`, then `pattern_disposition_description`
- `user`: `device.local_ip` is never a user and must not be mapped to user; use `user_name`, then `behaviors[0].user_name`
- `process_name`: `behaviors[0].filename`
- `command_line`: `behaviors[0].cmdline`
- `src_ip`: `local_ip`
- `dst_ip`: `connection_ip`
- `file_hash_sha256`: `sha256`, then `behaviors[0].sha256`

## Timestamp Handling
- Accept RFC3339 timestamps directly.
- Accept Unix epoch seconds and milliseconds and convert them to UTC RFC3339.
- Reject non-parsable timestamps.
- Normalize every accepted timestamp to UTC with trailing `Z`.

## Host Handling
- Trim whitespace.
- Convert to lowercase.
- Reject empty strings.
- Prefer the endpoint hostname over IP address when both exist.

## Severity Handling
- Normalize severity to one of: `informational`, `low`, `medium`, `high`, `critical`.
- Map numeric severities `0-1` to `informational`, `2-3` to `low`, `4-5` to `medium`, `6-7` to `high`, and `8-10` to `critical`.

## Processing Steps
1. Detect the source platform.
2. Extract fields using the source mapping rules.
3. Normalize host and timestamp.
4. Normalize severity.
5. Preserve the source-specific identifier and raw reference.
6. Validate required fields.
7. Emit structured JSON output.

## Acceptance Criteria
- Every accepted alert contains a non-empty `host`.
- Every accepted alert contains a UTC RFC3339 `timestamp`.
- Unsupported source formats are rejected with a clear validation error.
- Missing or invalid required fields result in `status: rejected`.
