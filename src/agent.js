import { createHash } from 'node:crypto';
import { AlertStore } from './alert-store.js';
import { DedupEngine } from './dedup-engine.js';

const FEEDBACK_ACTIONS = new Set(['split', 'merge', 'false_positive', 'confirmed']);

function compactTimestamp(isoTimestamp) {
  return isoTimestamp.replace(/[-:]/g, '').replace('.000', '');
}

function escapeMarkdown(value) {
  return String(value ?? '').replace(/[|]/g, '\\|');
}

function getNumericEnv(name, fallback, minimum, maximum) {
  const raw = process.env[name];
  if (raw === undefined) {
    return fallback;
  }

  const numeric = Number(raw);
  if (!Number.isFinite(numeric)) {
    return fallback;
  }

  return Math.min(maximum, Math.max(minimum, numeric));
}

export class CyberDedupAgent {
  constructor(options = {}) {
    this.store = options.store ?? new AlertStore(options);
    this.engine =
      options.engine ??
      new DedupEngine({
        store: this.store,
        dedupThreshold: options.dedupThreshold,
        clusterWindowMs: options.clusterWindowMs,
      });
  }

  async initialize() {
    await this.store.initialize();
    return this;
  }

  async processAlert(rawAlert) {
    await this.initialize();
    return this.engine.process(rawAlert);
  }

  async processBatch(alerts) {
    await this.initialize();

    const sortedAlerts = [...alerts].sort((left, right) => {
      const leftTimestamp = Date.parse(this.engine.normalize(left).timestamp);
      const rightTimestamp = Date.parse(this.engine.normalize(right).timestamp);
      return leftTimestamp - rightTimestamp;
    });

    const results = [];
    for (const alert of sortedAlerts) {
      results.push(await this.processAlert(alert));
    }

    const metrics = this.store.getMetrics();

    return {
      status: 'ok',
      batchId: this.generateBatchId(alerts),
      processed: results.length,
      results,
      metrics,
    };
  }

  async listIncidents() {
    await this.initialize();
    return this.store.listIncidents();
  }

  async applyFeedback(input) {
    await this.initialize();

    const action = String(input.action ?? '').trim().toLowerCase();
    if (!FEEDBACK_ACTIONS.has(action)) {
      throw new Error(`unsupported feedback action: ${action}`);
    }

    const targets = Array.isArray(input.targets) ? input.targets.map((item) => String(item)) : [];
    if (targets.length === 0) {
      throw new Error('feedback targets must contain at least one identifier');
    }

    if (action === 'split' && targets.length !== 1) {
      throw new Error('split feedback requires exactly one target incident');
    }

    if (action === 'merge' && targets.length < 2) {
      throw new Error('merge feedback requires at least two target incidents');
    }

    const timestamp = new Date().toISOString();
    const correctionId = `CORR-${compactTimestamp(timestamp)}-${String(this.store.feedbackById.size + 1).padStart(4, '0')}`;
    const entry = {
      correctionId,
      action,
      timestamp,
      actor: String(input.actor ?? 'analyst'),
      targets,
      resultingState:
        action === 'false_positive'
          ? 'suppressed_false_positive'
          : action === 'confirmed'
            ? 'confirmed_malicious'
            : action,
      reason: String(input.reason ?? 'manual analyst correction'),
      evidenceRefs: Array.isArray(input.evidenceRefs) ? input.evidenceRefs.map((item) => String(item)) : [],
      metadata: input.metadata ?? {},
    };

    return this.store.appendFeedback(entry);
  }

  async generateReport() {
    await this.initialize();

    const metrics = this.store.getMetrics();
    const incidents = this.store.listIncidents().incidents.sort((left, right) => {
      const severityOrder = ['critical', 'high', 'medium', 'low', 'informational'];
      const severityDelta = severityOrder.indexOf(left.severity) - severityOrder.indexOf(right.severity);
      if (severityDelta !== 0) {
        return severityDelta;
      }
      return Date.parse(left.startTime) - Date.parse(right.startTime);
    });

    const noiseReductionPercent =
      metrics.totalAlerts === 0 ? 0 : Number(((metrics.suppressedDuplicates / metrics.totalAlerts) * 100).toFixed(2));

    const duplicateVolumeByHost = new Map();
    for (const alert of this.store.getAllAlerts()) {
      if (alert.dedupDecision === 'exact_duplicate' || alert.dedupDecision === 'probable_duplicate') {
        duplicateVolumeByHost.set(alert.host, (duplicateVolumeByHost.get(alert.host) ?? 0) + 1);
      }
    }

    const topHosts = [...duplicateVolumeByHost.entries()]
      .sort((left, right) => right[1] - left[1])
      .slice(0, 5);

    const lines = [
      '# SOC Triage Report',
      '',
      '## Summary',
      `- Total alerts processed: ${metrics.totalAlerts}`,
      `- Distinct alerts retained: ${metrics.distinctAlerts}`,
      `- Suppressed duplicates: ${metrics.suppressedDuplicates}`,
      `- Noise reduction: ${noiseReductionPercent}%`,
      '',
      '## Incident Overview',
    ];

    if (incidents.length === 0) {
      lines.push('- No incidents recorded.');
    } else {
      for (const incident of incidents) {
        lines.push(
          `- ${escapeMarkdown(incident.incidentId)} | Host: ${escapeMarkdown(incident.host)} | Severity: ${incident.severity} | Range: ${incident.startTime} -> ${incident.endTime} | Alerts: ${incident.alertCount}`,
        );
      }
    }

    lines.push('', '## Duplicate Suppression');
    lines.push(`- Exact duplicate count: ${metrics.exactDuplicateCount}`);
    lines.push(`- Probable duplicate count: ${metrics.probableDuplicateCount}`);
    lines.push(`- Total suppressed count: ${metrics.suppressedDuplicates}`);

    if (topHosts.length === 0) {
      lines.push('- Hosts with highest duplicate volume: none');
    } else {
      lines.push(
        `- Hosts with highest duplicate volume: ${topHosts
          .map(([host, count]) => `${escapeMarkdown(host)} (${count})`)
          .join(', ')}`,
      );
    }

    lines.push('', '## Recommended Analyst Actions');

    const highestSeverityIncident = incidents[0];
    if (!highestSeverityIncident) {
      lines.push('- No immediate analyst action required.');
    } else if (highestSeverityIncident.severity === 'critical') {
      lines.push('- Immediate escalation for critical incidents.');
    } else if (highestSeverityIncident.severity === 'high') {
      lines.push('- Urgent analyst review for high-severity incidents.');
    } else if (highestSeverityIncident.severity === 'medium') {
      lines.push('- Queue medium-severity incidents for investigation.');
    } else if (highestSeverityIncident.severity === 'low') {
      lines.push('- Monitor low-severity incidents and document outcomes.');
    } else {
      lines.push('- Retain informational incidents for context.');
    }

    return {
      status: 'ok',
      reportMarkdown: lines.join('\n'),
      metrics: {
        totalAlerts: metrics.totalAlerts,
        distinctAlerts: metrics.distinctAlerts,
        suppressedDuplicates: metrics.suppressedDuplicates,
        noiseReductionPercent,
      },
    };
  }

  generateBatchId(alerts) {
    const digest = createHash('sha256').update(JSON.stringify(alerts), 'utf8').digest('hex');
    return `batch-${digest.slice(0, 16)}`;
  }
}

export async function createAgent(options = {}) {
  const resolvedOptions = {
    ...options,
    dataDir: options.dataDir ?? process.env.STORE_PATH,
    dedupThreshold: options.dedupThreshold ?? getNumericEnv('DEDUP_THRESHOLD', 0.95, 0, 1),
    clusterWindowMs:
      options.clusterWindowMs ?? getNumericEnv('CLUSTER_WINDOW_MS', 30 * 60 * 1000, 1, Number.MAX_SAFE_INTEGER),
  };

  const agent = new CyberDedupAgent(resolvedOptions);
  await agent.initialize();
  return agent;
}
