function normalizeText(value) {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function tokenize(text) {
  const normalized = normalizeText(text);
  return normalized.length === 0 ? [] : normalized.split(' ');
}

function computeTermFrequency(tokens) {
  const frequencies = new Map();

  if (tokens.length === 0) {
    return frequencies;
  }

  for (const token of tokens) {
    frequencies.set(token, (frequencies.get(token) ?? 0) + 1);
  }

  for (const [token, count] of frequencies.entries()) {
    frequencies.set(token, count / tokens.length);
  }

  return frequencies;
}

function computeInverseDocumentFrequency(documents) {
  const documentCount = documents.length;
  const documentFrequencies = new Map();

  for (const tokens of documents) {
    const uniqueTokens = new Set(tokens);
    for (const token of uniqueTokens) {
      documentFrequencies.set(token, (documentFrequencies.get(token) ?? 0) + 1);
    }
  }

  const inverseDocumentFrequency = new Map();

  for (const [token, frequency] of documentFrequencies.entries()) {
    inverseDocumentFrequency.set(token, Math.log((1 + documentCount) / (1 + frequency)) + 1);
  }

  return inverseDocumentFrequency;
}

function buildTfIdfVector(termFrequency, inverseDocumentFrequency) {
  const vector = new Map();

  for (const [token, tf] of termFrequency.entries()) {
    vector.set(token, tf * (inverseDocumentFrequency.get(token) ?? 0));
  }

  return vector;
}

export function cosineSimilarity(leftVector, rightVector) {
  if (leftVector.size === 0 || rightVector.size === 0) {
    return 0;
  }

  let dotProduct = 0;
  let leftMagnitude = 0;
  let rightMagnitude = 0;

  for (const value of leftVector.values()) {
    leftMagnitude += value * value;
  }

  for (const value of rightVector.values()) {
    rightMagnitude += value * value;
  }

  const [smallerVector, largerVector] =
    leftVector.size <= rightVector.size ? [leftVector, rightVector] : [rightVector, leftVector];

  for (const [token, value] of smallerVector.entries()) {
    dotProduct += value * (largerVector.get(token) ?? 0);
  }

  if (leftMagnitude === 0 || rightMagnitude === 0) {
    return 0;
  }

  const score = dotProduct / (Math.sqrt(leftMagnitude) * Math.sqrt(rightMagnitude));
  return Number.isFinite(score) ? Math.max(0, Math.min(1, score)) : 0;
}

export function tfidfCosineSimilarity(leftText, rightText) {
  const documents = [tokenize(leftText), tokenize(rightText)];
  const inverseDocumentFrequency = computeInverseDocumentFrequency(documents);
  const leftVector = buildTfIdfVector(computeTermFrequency(documents[0]), inverseDocumentFrequency);
  const rightVector = buildTfIdfVector(computeTermFrequency(documents[1]), inverseDocumentFrequency);
  const score = cosineSimilarity(leftVector, rightVector);

  return {
    method: 'tfidf_cosine_similarity',
    score,
  };
}
