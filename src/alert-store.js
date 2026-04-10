import { mkdir, open, readFile } from 'node:fs/promises';
import path from 'node:path';

function cloneRecord(record) {
  return JSON.parse(JSON.stringify(record));
}

function compareIsoDates(left, right) {
  return Date.parse(left) - Date.parse(right);
}

function ensureArrayIndex(map, key) {
  if (!map.has(key)) {
    map.set(key, []);
  }
  return map.get(key);
}

export class AlertStore {
  constructor(options = {}) {
    const rootDir = options.rootDir ?? process.cwd();
    this.dataDir = options.dataDir ?? path.join(rootDir, 'data');
    this.alertsPath = path.join(this.dataDir, 'alerts.jsonl');
    this.incidentsPath = path.join(this.dataDir, 'incidents.jsonl');
    this.feedbackPath = path.join(this.dataDir, 'feedback.jsonl');

    this.alertsById = new Map();
    this.alertsByFingerprint = new Map();
    this.alertsByHost = new Map();
    this.incidentsById = new Map();
    this.incidentsByHost = new Map();
    this.feedbackById = new Map();

    this.ready = false;
  }

  async initialize() {
    if (this.ready) {
      return this;
    }

    await mkdir(this.dataDir, { recursive: true });
    await this.#ensureFile(this.alertsPath);
    await this.#ensureFile(this.incidentsPath);
    await this.#ensureFile(this.feedbackPath);

    await this.#loadAlerts();
    await this.#loadIncidents();
    await this.#loadFeedback();

    this.ready = true;
    return this;
  }

  async append(record) {
    return this.appendAlert(record);
  }

  async appendAlert(record) {
    await this.initialize();
    await this.#appendJsonLine(this.alertsPath, record);
    this.#indexAlert(record);
    return { status: 'appended', alertId: record.alertId };
  }

  lookupById(alertId) {
    const record = this.alertsById.get(alertId) ?? null;
    return {
      found: record !== null,
      record: record ? cloneRecord(record) : null,
    };
  }

  getAlertById(alertId) {
    const record = this.alertsById.get(alertId) ?? null;
    return record ? cloneRecord(record) : null;
  }

  lookupByFingerprint(fingerprint) {
    const records = (this.alertsByFingerprint.get(fingerprint) ?? []).map(cloneRecord);
    return {
      count: records.length,
      records,
    };
  }

  queryByHostWindow(host, startTime, endTime) {
    const start = typeof startTime === 'number' ? startTime : Date.parse(startTime);
    const end = typeof endTime === 'number' ? endTime : Date.parse(endTime);
    const records = (this.alertsByHost.get(host) ?? []).filter((record) => {
      const timestamp = Date.parse(record.timestamp);
      return timestamp >= start && timestamp <= end;
    });

    return {
      count: records.length,
      records: records.map(cloneRecord),
    };
  }

  async upsertIncident(incident) {
    await this.initialize();
    await this.#appendJsonLine(this.incidentsPath, incident);
    this.#indexIncident(incident);
    return { status: 'upserted', incidentId: incident.incidentId };
  }

  getIncidentById(incidentId) {
    const record = this.incidentsById.get(incidentId) ?? null;
    return record ? cloneRecord(record) : null;
  }

  getIncidentsByHost(host) {
    return (this.incidentsByHost.get(host) ?? []).map(cloneRecord);
  }

  listIncidents() {
    const incidents = [...this.incidentsById.values()]
      .map(cloneRecord)
      .sort((left, right) => compareIsoDates(left.startTime, right.startTime));

    return {
      count: incidents.length,
      incidents,
    };
  }

  async appendFeedback(entry) {
    await this.initialize();
    await this.#appendJsonLine(this.feedbackPath, entry);
    this.feedbackById.set(entry.correctionId, cloneRecord(entry));
    return {
      status: 'accepted',
      correctionEntry: cloneRecord(entry),
    };
  }

  getAllAlerts() {
    return [...this.alertsById.values()]
      .map(cloneRecord)
      .sort((left, right) => compareIsoDates(left.timestamp, right.timestamp));
  }

  getMetrics() {
    const alerts = [...this.alertsById.values()];
    let exactDuplicateCount = 0;
    let probableDuplicateCount = 0;

    for (const alert of alerts) {
      if (alert.dedupDecision === 'exact_duplicate') {
        exactDuplicateCount += 1;
      } else if (alert.dedupDecision === 'probable_duplicate') {
        probableDuplicateCount += 1;
      }
    }

    return {
      totalAlerts: alerts.length,
      exactDuplicateCount,
      probableDuplicateCount,
      suppressedDuplicates: exactDuplicateCount + probableDuplicateCount,
      distinctAlerts: alerts.length - exactDuplicateCount - probableDuplicateCount,
    };
  }

  async #ensureFile(filePath) {
    const handle = await open(filePath, 'a+');
    await handle.close();
  }

  async #loadAlerts() {
    const content = await readFile(this.alertsPath, 'utf8');
    if (content.trim().length === 0) {
      return;
    }

    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      this.#indexAlert(JSON.parse(trimmed));
    }
  }

  async #loadIncidents() {
    const content = await readFile(this.incidentsPath, 'utf8');
    if (content.trim().length === 0) {
      return;
    }

    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      this.#indexIncident(JSON.parse(trimmed));
    }
  }

  async #loadFeedback() {
    const content = await readFile(this.feedbackPath, 'utf8');
    if (content.trim().length === 0) {
      return;
    }

    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      const entry = JSON.parse(trimmed);
      this.feedbackById.set(entry.correctionId, entry);
    }
  }

  async #appendJsonLine(filePath, record) {
    const handle = await open(filePath, 'a');
    try {
      await handle.writeFile(`${JSON.stringify(record)}\n`, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
  }

  #indexAlert(record) {
    const clonedRecord = cloneRecord(record);
    this.alertsById.set(clonedRecord.alertId, clonedRecord);

    if (clonedRecord.fingerprint) {
      const fingerprintBucket = ensureArrayIndex(this.alertsByFingerprint, clonedRecord.fingerprint);
      const fingerprintIndex = fingerprintBucket.findIndex((item) => item.alertId === clonedRecord.alertId);
      if (fingerprintIndex === -1) {
        fingerprintBucket.push(clonedRecord);
      } else {
        fingerprintBucket[fingerprintIndex] = clonedRecord;
      }
      fingerprintBucket.sort((left, right) => compareIsoDates(left.timestamp, right.timestamp));
    }

    if (clonedRecord.host) {
      const hostBucket = ensureArrayIndex(this.alertsByHost, clonedRecord.host);
      const hostIndex = hostBucket.findIndex((item) => item.alertId === clonedRecord.alertId);
      if (hostIndex === -1) {
        hostBucket.push(clonedRecord);
      } else {
        hostBucket[hostIndex] = clonedRecord;
      }
      hostBucket.sort((left, right) => compareIsoDates(left.timestamp, right.timestamp));
    }
  }

  #indexIncident(record) {
    const clonedRecord = cloneRecord(record);
    this.incidentsById.set(clonedRecord.incidentId, clonedRecord);

    const hostBucket = ensureArrayIndex(this.incidentsByHost, clonedRecord.host);
    const hostIndex = hostBucket.findIndex((item) => item.incidentId === clonedRecord.incidentId);

    if (hostIndex === -1) {
      hostBucket.push(clonedRecord);
    } else {
      hostBucket[hostIndex] = clonedRecord;
    }

    hostBucket.sort((left, right) => compareIsoDates(left.startTime, right.startTime));
  }
}
