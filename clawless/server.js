import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAgent } from '../src/agent.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '..');
const parsedPort = Number(process.env.PORT ?? 3000);
const port = Number.isInteger(parsedPort) && parsedPort > 0 ? parsedPort : 3000;
const dataDir = process.env.STORE_PATH
  ? path.resolve(process.env.STORE_PATH)
  : path.join(projectRoot, 'data');

const agent = await createAgent({
  rootDir: projectRoot,
  dataDir,
});

function setCorsHeaders(response) {
  response.setHeader('Access-Control-Allow-Origin', '*');
  response.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  response.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}

function sendJson(response, statusCode, payload) {
  setCorsHeaders(response);
  response.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(payload));
}

async function readJsonBody(request) {
  const chunks = [];
  let size = 0;

  for await (const chunk of request) {
    size += chunk.length;
    if (size > 1024 * 1024) {
      const error = new Error('request body exceeds 1 MB limit');
      error.statusCode = 413;
      throw error;
    }
    chunks.push(chunk);
  }

  const rawBody = Buffer.concat(chunks).toString('utf8').trim();
  if (!rawBody) {
    const error = new Error('request body is required');
    error.statusCode = 400;
    throw error;
  }

  try {
    return JSON.parse(rawBody);
  } catch {
    const error = new Error('request body must be valid JSON');
    error.statusCode = 400;
    throw error;
  }
}

const server = createServer(async (request, response) => {
  const requestUrl = new URL(request.url ?? '/', `http://${request.headers.host ?? 'localhost'}`);

  if (request.method === 'OPTIONS') {
    setCorsHeaders(response);
    response.writeHead(204);
    response.end();
    return;
  }

  try {
    if (request.method === 'GET' && requestUrl.pathname === '/health') {
      sendJson(response, 200, {
        status: 'ok',
        service: 'cyberdedup',
        port,
        storePath: dataDir,
      });
      return;
    }

    if (request.method === 'GET' && requestUrl.pathname === '/incidents') {
      const result = await agent.listIncidents();
      sendJson(response, 200, result);
      return;
    }

    if (request.method === 'POST' && requestUrl.pathname === '/ingest') {
      const payload = await readJsonBody(request);
      const result = Array.isArray(payload) ? await agent.processBatch(payload) : await agent.processAlert(payload);
      sendJson(response, 200, result);
      return;
    }

    if (request.method === 'POST' && requestUrl.pathname === '/feedback') {
      const payload = await readJsonBody(request);
      const result = await agent.applyFeedback(payload);
      sendJson(response, 200, result);
      return;
    }

    sendJson(response, 404, {
      status: 'error',
      error: 'route not found',
    });
  } catch (error) {
    const statusCode =
      typeof error?.statusCode === 'number' && error.statusCode >= 400 && error.statusCode < 600
        ? error.statusCode
        : 500;

    sendJson(response, statusCode, {
      status: 'error',
      error: error instanceof Error ? error.message : String(error),
    });
  }
});

server.listen(port, () => {
  process.stdout.write(
    JSON.stringify({
      status: 'ok',
      message: 'cyberdedup clawless server listening',
      port,
      storePath: dataDir,
    }) + '\n',
  );
});

process.on('SIGINT', () => {
  server.close(() => process.exit(0));
});

process.on('SIGTERM', () => {
  server.close(() => process.exit(0));
});
