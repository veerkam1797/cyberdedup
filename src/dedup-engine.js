import { createHash } from 'node:crypto';
import { createFingerprint } from './fingerprint.js';
import { tfidfCosineSimilarity } from './similarity.js';

const EXACT_MATCH_WINDOW_MS = 24 * 60 * 60 * 1000;
const FUZZY_MATCH_WINDOW_MS = 6 * 60 * 60 * 1000;
const INCIDENT_WINDOW_MS = 30 * 60 * 1000;

const SEVERITY_LEVELS = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function collapseWhitespace(value) {
  return String(value ?? '').trim().replace(/\s+/g, ' ');
}

function lower(value) {
  return collapseWhitespace(value).toLowerCase();
}

function getNestedValue(record, path) {
  return path.split('.').reduce((current, segment) => {
    if (current === null || current === undefined) {
      return undefined;
    }
    return current[segment];
  }, record);
}

function firstValue(record, paths) {
  for (const path of paths) {
    const value = path.includes('.') ? getNestedValue(record, path) : record[path];
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      return value;
    }
  }
  return undefined;
}

function normalizeSeverity(value) {
  if (value === undefined || value === null) {
    return 'medium';
  }

  if (typeof value === 'number') {
    if (value <= 1) return 'informational';
    if (value <= 3) return 'low';
    if (value <= 5) return 'medium';
    if (value <= 7) return 'high';
    return 'critical';
  }

  const normalized = lower(value);
  const numeric = Number(normalized);

  if (!Number.isNaN(numeric)) {
    return normalizeSeverity(numeric);
  }

  if (normalized === 'info' || normalized === 'informational') return 'informational';
  if (normalized === 'low') return 'low';
  if (normalized === 'medium' || normalized === 'moderate') return 'medium';
  if (normalized === 'high') return 'high';
  if (normalized === 'critical' || normalized === 'severe') return 'critical';
  return 'medium';
}

function normalizeHost(value) {
  const host = lower(value);
  if (!host) {
    throw new Error('missing host');
  }
  return host;
}

function normalizeTimestamp(value) {
  if (value === undefined || value === null || String(value).trim() === '') {
    throw new Error('missing timestamp');
  }

  if (typeof value === 'number') {
    const milliseconds = value > 1e12 ? value : value * 1000;
    return new Date(milliseconds).toISOString();
  }

  const raw = String(value).trim();
  const numeric = Number(raw);
  if (!Number.isNaN(numeric) && raw !== '') {
    const milliseconds = numeric > 1e12 ? numeric : numeric * 1000;
    return new Date(milliseconds).toISOString();
  }

  const parsed = Date.parse(raw);
  if (Number.isNaN(parsed)) {
    throw new Error('invalid timestamp');
  }
  return new Date(parsed).toISOString();
}

function highestSeverity(left, right) {
  return SEVERITY_LEVELS[left] >= SEVERITY_LEVELS[right] ? left : right;
}

function buildSimilarityDocument(alert) {
  return [
    alert.title,
    alert.description,
    alert.category,
    alert.processName,
    alert.commandLine,
  ]
    .filter(Boolean)
    .map(collapseWhitespace)
    .join(' ');
}

function compactTimestamp(isoTimestamp) {
  return isoTimestamp.replace(/[-:]/g, '').replace('.000', '');
}

function hashPrefix(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 8);
}

function clampNumber(value, fallback, minimum, maximum) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) {
    return fallback;
  }

  return Math.min(maximum, Math.max(minimum, numeric));
}

export class DedupEngine {
  constructor(options) {
    this.store = options.store;
    this.dedupThreshold = clampNumber(options.dedupThreshold, 0.95, 0, 1);
    this.clusterWindowMs = clampNumber(options.clusterWindowMs, INCIDENT_WINDOW_MS, 1, Number.MAX_SAFE_INTEGER);
    this.fuzzyMatchWindowMs = clampNumber(options.fuzzyMatchWindowMs, FUZZY_MATCH_WINDOW_MS, 1, Number.MAX_SAFE_INTEGER);
    this.exactMatchWindowMs = clampNumber(options.exactMatchWindowMs, EXACT_MATCH_WINDOW_MS, 1, Number.MAX_SAFE_INTEGER);
  }

  normalize(rawAlert) {
    const detectedSource = this.#detectSource(rawAlert);
    const source = collapseWhitespace(
      firstValue(rawAlert, ['source', 'ProductName', 'event.module', 'product']) ?? detectedSource,
    );
    const titleCandidate = firstValue(rawAlert, [
      'title',
      'AlertName',
      'kibana.alert.rule.name',
      'signal.rule.name',
      'rule_name',
      'name',
      'category',
      'AlertType',
    ]);
    const title = collapseWhitespace(titleCandidate ?? source);
    const category = collapseWhitespace(
      firstValue(rawAlert, [
        'category',
        'AlertType',
        'event.category',
        'rule_name',
        'kibana.alert.rule.name',
        'signal.rule.name',
      ]) ?? title,
    );
    const host = normalizeHost(
      firstValue(rawAlert, ['host.name', 'HostName', 'CompromisedEntity', 'device.hostname', 'host']),
    );
    const timestamp = normalizeTimestamp(
      firstValue(rawAlert, ['timestamp', '@timestamp', '_time', 'TimeGenerated', 'created_timestamp']),
    );

    const alertIdCandidate = firstValue(rawAlert, [
      'alertId',
      'alert_id',
      'id',
      'sid',
      'search_id',
      'result_id',
      '_id',
      'event.id',
      'kibana.alert.uuid',
      'SystemAlertId',
      'DetectId',
    ]);

    const alertId =
      collapseWhitespace(alertIdCandidate) ||
      `alert-${createHash('sha256')
        .update(`${host}|${timestamp}|${title}|${source}`, 'utf8')
        .digest('hex')
        .slice(0, 16)}`;

    const normalized = {
      alertId,
      sourcePlatform: lower(detectedSource),
      source: lower(source),
      severity: normalizeSeverity(firstValue(rawAlert, ['severity', 'AlertSeverity', 'event.severity', 'max_severity'])),
      category: lower(category),
      title,
      description: collapseWhitespace(
        firstValue(rawAlert, ['description', 'Description', 'message', 'behaviors.0.description']) ?? '',
      ),
      host,
      timestamp,
      user: collapseWhitespace(firstValue(rawAlert, ['user', 'user.name', 'AccountName', 'user_name']) ?? ''),
      processName: collapseWhitespace(
        firstValue(rawAlert, ['processName', 'process_name', 'ProcessName', 'process.name', 'behaviors.0.filename']) ?? '',
      ),
      commandLine: collapseWhitespace(
        firstValue(rawAlert, [
          'commandLine',
          'CommandLine',
          'process.command_line',
          'process_exec',
          'behaviors.0.cmdline',
        ]) ?? '',
      ),
      srcIp: collapseWhitespace(firstValue(rawAlert, ['src_ip', 'SourceIP', 'source.ip', 'src', 'local_ip']) ?? ''),
      dstIp: collapseWhitespace(
        firstValue(rawAlert, ['dst_ip', 'DestinationIP', 'destination.ip', 'dest', 'connection_ip']) ?? '',
      ),
      fileHashSha256: lower(
        firstValue(rawAlert, ['file_hash_sha256', 'file.hash.sha256', 'sha256', 'FileHash']) ?? '',
      ),
      raw: rawAlert,
    };

    const { fingerprint } = createFingerprint(normalized);
    normalized.fingerprint = fingerprint;
    normalized.document = buildSimilarityDocument(normalized);
    return normalized;
  }

  async process(rawAlert) {
    const normalizedAlert = this.normalize(rawAlert);
    const fingerprintMatch = this.#findFingerprintMatch(normalizedAlert);
    const fuzzyMatch = fingerprintMatch ? null : this.#findFuzzyMatch(normalizedAlert);
    const chosenMatch = fingerprintMatch ?? fuzzyMatch;
    const incident = await this.#resolveIncident(normalizedAlert, chosenMatch);

    const storedAlert = {
      ...normalizedAlert,
      dedupDecision: chosenMatch?.decision ?? 'distinct',
      confidenceScore: chosenMatch?.confidenceScore ?? 0,
      matchedAlertId: chosenMatch?.record.alertId ?? null,
      incidentId: incident.incidentId,
      storedAt: new Date().toISOString(),
    };

    delete storedAlert.document;

    await this.store.appendAlert(storedAlert);
    await this.store.upsertIncident(incident);

    return {
      status: 'ok',
      normalizedAlert: storedAlert,
      deduplication: chosenMatch
        ? {
            decision: chosenMatch.decision,
            confidenceScore: chosenMatch.confidenceScore,
            matchedAlertId: chosenMatch.record.alertId,
            evidence: chosenMatch.evidence,
          }
        : {
            decision: 'distinct',
            confidenceScore: 0,
            matchedAlertId: null,
            evidence: {
              hostEqual: false,
              categoryEqual: false,
              titleEqual: false,
              timeDeltaSeconds: null,
              similarityScore: 0,
            },
          },
      incident,
    };
  }

  #detectSource(rawAlert) {
    if (rawAlert.sourcePlatform) {
      return rawAlert.sourcePlatform;
    }
    if (rawAlert._time || rawAlert.sourcetype || rawAlert.sid || rawAlert.search_id || rawAlert.result_id) {
      return 'splunk';
    }
    if (rawAlert['@timestamp'] || rawAlert.event || rawAlert.host?.name) {
      return 'elastic';
    }
    if (rawAlert.TimeGenerated || rawAlert.SystemAlertId || rawAlert.AlertName) {
      return 'sentinel';
    }
    if (rawAlert.device?.hostname || rawAlert.DetectId || rawAlert.cid) {
      return 'crowdstrike';
    }
    return 'generic';
  }

  #findFingerprintMatch(alert) {
    const matches = this.store.lookupByFingerprint(alert.fingerprint).records.filter((candidate) => {
      if (candidate.alertId === alert.alertId) {
        return false;
      }
      if (candidate.host !== alert.host) {
        return false;
      }
      const delta = Math.abs(Date.parse(candidate.timestamp) - Date.parse(alert.timestamp));
      return delta <= this.exactMatchWindowMs;
    });

    if (matches.length === 0) {
      return null;
    }

    matches.sort(
      (left, right) =>
        Math.abs(Date.parse(left.timestamp) - Date.parse(alert.timestamp)) -
        Math.abs(Date.parse(right.timestamp) - Date.parse(alert.timestamp)),
    );

    const record = matches[0];
    const timeDeltaSeconds = Math.abs(Date.parse(record.timestamp) - Date.parse(alert.timestamp)) / 1000;

    return {
      decision: 'exact_duplicate',
      confidenceScore: timeDeltaSeconds <= 300 ? 0.99 : 0.95,
      record,
      evidence: {
        hostEqual: record.host === alert.host,
        categoryEqual: record.category === alert.category,
        titleEqual: lower(record.title) === lower(alert.title),
        timeDeltaSeconds,
        similarityScore: 1,
      },
    };
  }

  #findFuzzyMatch(alert) {
    const endTime = Date.parse(alert.timestamp);
    const startTime = endTime - this.fuzzyMatchWindowMs;
    const candidates = this.store.queryByHostWindow(alert.host, startTime, endTime).records.filter((candidate) => {
      return candidate.alertId !== alert.alertId;
    });

    let bestMatch = null;

    for (const candidate of candidates) {
      const { score } = tfidfCosineSimilarity(alert.document, candidate.document ?? buildSimilarityDocument(candidate));
      const timeDeltaSeconds = Math.abs(Date.parse(candidate.timestamp) - Date.parse(alert.timestamp)) / 1000;
      const sameCategory = candidate.category === alert.category;
      const sameProcess = lower(candidate.processName) === lower(alert.processName) && Boolean(alert.processName);
      const sameFileHash = candidate.fileHashSha256 && candidate.fileHashSha256 === alert.fileHashSha256;

      let confidenceScore = score;
      if (sameCategory) confidenceScore += 0.03;
      if (sameProcess) confidenceScore += 0.02;
      if (sameFileHash) confidenceScore += 0.02;
      if (Math.abs(SEVERITY_LEVELS[candidate.severity] - SEVERITY_LEVELS[alert.severity]) > 1) {
        confidenceScore -= 0.05;
      }
      if (timeDeltaSeconds > 3600) {
        confidenceScore -= 0.1;
      }

      confidenceScore = Math.max(0, Math.min(0.99, confidenceScore));

      const secondaryThreshold = Math.max(0, this.dedupThreshold - 0.05);
      const passes =
        (score >= this.dedupThreshold && sameCategory) ||
        (score >= secondaryThreshold && sameProcess && timeDeltaSeconds <= 900);

      if (!passes) {
        continue;
      }

      if (!bestMatch || confidenceScore > bestMatch.confidenceScore) {
        bestMatch = {
          decision: 'probable_duplicate',
          confidenceScore,
          record: candidate,
          evidence: {
            hostEqual: candidate.host === alert.host,
            categoryEqual: sameCategory,
            titleEqual: lower(candidate.title) === lower(alert.title),
            timeDeltaSeconds,
            similarityScore: score,
          },
        };
      }
    }

    return bestMatch;
  }

  async #resolveIncident(alert, match) {
    const now = new Date().toISOString();
    const alertTimestampMs = Date.parse(alert.timestamp);

    if (match?.record.incidentId) {
      const existingIncident = this.store.getIncidentById(match.record.incidentId);
      if (existingIncident) {
        return this.#mergeAlertIntoIncident(existingIncident, alert, now);
      }
    }

    const hostIncidents = this.store.getIncidentsByHost(alert.host);
    const matchingIncident = hostIncidents
      .filter((incident) => {
        const incidentStart = Date.parse(incident.startTime);
        const incidentEnd = Date.parse(incident.endTime);
        return (
          alertTimestampMs >= incidentStart - this.clusterWindowMs &&
          alertTimestampMs <= incidentEnd + this.clusterWindowMs
        );
      })
      .sort((left, right) => Date.parse(right.endTime) - Date.parse(left.endTime))[0];

    if (matchingIncident) {
      return this.#mergeAlertIntoIncident(matchingIncident, alert, now);
    }

    if (match?.record) {
      return this.#createIncidentFromAlerts([match.record, alert], now);
    }

    return this.#createIncidentFromAlerts([alert], now);
  }

  #mergeAlertIntoIncident(existingIncident, alert, now) {
    const alertIds = new Set(existingIncident.alertIds);
    alertIds.add(alert.alertId);

    return {
      ...existingIncident,
      severity: highestSeverity(existingIncident.severity, alert.severity),
      startTime:
        Date.parse(existingIncident.startTime) <= Date.parse(alert.timestamp)
          ? existingIncident.startTime
          : alert.timestamp,
      endTime:
        Date.parse(existingIncident.endTime) >= Date.parse(alert.timestamp)
          ? existingIncident.endTime
          : alert.timestamp,
      alertIds: [...alertIds].sort(),
      alertCount: alertIds.size,
      updatedAt: now,
      version: (existingIncident.version ?? 1) + 1,
    };
  }

  #createIncidentFromAlerts(alerts, now) {
    const sortedAlerts = [...alerts].sort((left, right) => Date.parse(left.timestamp) - Date.parse(right.timestamp));
    const firstAlert = sortedAlerts[0];
    const prefix = `INC-${hashPrefix(firstAlert.host)}-${compactTimestamp(firstAlert.timestamp)}`;
    const sequence =
      String(
        this.store.getIncidentsByHost(firstAlert.host).filter((incident) => incident.incidentId.startsWith(prefix)).length + 1,
      ).padStart(3, '0');

    let severity = sortedAlerts[0].severity;
    const alertIds = [];

    for (const alert of sortedAlerts) {
      severity = highestSeverity(severity, alert.severity);
      alertIds.push(alert.alertId);
    }

    return {
      incidentId: `${prefix}-${sequence}`,
      host: firstAlert.host,
      startTime: sortedAlerts[0].timestamp,
      endTime: sortedAlerts[sortedAlerts.length - 1].timestamp,
      severity,
      alertIds: [...new Set(alertIds)].sort(),
      alertCount: new Set(alertIds).size,
      createdAt: now,
      updatedAt: now,
      version: 1,
    };
  }
}
