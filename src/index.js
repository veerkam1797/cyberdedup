#!/usr/bin/env node

import { readFile } from 'node:fs/promises';
import { createAgent } from './agent.js';

function parseArgs(argv) {
  const args = { flags: new Map() };

  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (!token.startsWith('--')) {
      continue;
    }

    const next = argv[index + 1];
    if (!next || next.startsWith('--')) {
      args.flags.set(token, true);
      continue;
    }

    args.flags.set(token, next);
    index += 1;
  }

  return args;
}

async function readInput(specification) {
  if (typeof specification !== 'string') {
    return specification;
  }

  const trimmed = specification.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed);
  }

  const content = await readFile(trimmed, 'utf8');

  if (trimmed.endsWith('.jsonl')) {
    return content
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  }

  return JSON.parse(content);
}

function printJson(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function usage() {
  const message = [
    'cyberdedup CLI',
    '',
    'Usage:',
    '  node src/index.js --alert <file-or-json>',
    '  node src/index.js --batch <file-or-json>',
    '  node src/index.js --report',
    '  node src/index.js --feedback <file-or-json>',
    '  node src/index.js --incidents',
  ].join('\n');

  process.stdout.write(`${message}\n`);
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  const agent = await createAgent();

  if (parsed.flags.size === 0) {
    usage();
    process.exitCode = 1;
    return;
  }

  if (parsed.flags.has('--alert')) {
    const rawAlert = await readInput(parsed.flags.get('--alert'));
    const result = await agent.processAlert(rawAlert);
    printJson(result);
  }

  if (parsed.flags.has('--batch')) {
    const rawBatch = await readInput(parsed.flags.get('--batch'));
    if (!Array.isArray(rawBatch)) {
      throw new Error('batch input must be an array or JSONL sequence');
    }
    const result = await agent.processBatch(rawBatch);
    printJson(result);
  }

  if (parsed.flags.has('--feedback')) {
    const feedback = await readInput(parsed.flags.get('--feedback'));
    const result = await agent.applyFeedback(feedback);
    printJson(result);
  }

  if (parsed.flags.has('--incidents')) {
    const result = await agent.listIncidents();
    printJson(result);
  }

  if (parsed.flags.has('--report')) {
    const result = await agent.generateReport();
    printJson(result);
  }
}

main().catch((error) => {
  printJson({
    status: 'error',
    error: error instanceof Error ? error.message : String(error),
  });
  process.exitCode = 1;
});
