import { createHash } from 'node:crypto';

const FINGERPRINT_FIELDS = ['source', 'severity', 'category', 'title', 'host'];

function normalizeField(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

export function createFingerprintInput(alert) {
  return FINGERPRINT_FIELDS.map((field) => normalizeField(alert[field])).join('|');
}

export function createFingerprint(alert) {
  const canonicalInput = createFingerprintInput(alert);
  const fingerprint = createHash('sha256').update(canonicalInput, 'utf8').digest('hex');

  return {
    algorithm: 'sha256',
    canonicalInput,
    fingerprint,
  };
}

export { FINGERPRINT_FIELDS };
