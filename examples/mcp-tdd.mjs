#!/usr/bin/env node
/**
 * Test-driven checks against an Attesso MCP endpoint (Node.js, no dependencies).
 *
 * Usage:
 *   node mcp-tdd.mjs protocol [endpoint]        No token needed.
 *   node mcp-tdd.mjs tools [endpoint]           Needs ATTESSO_MCP_TOKEN (Bearer access token).
 *   node mcp-tdd.mjs receipt <file> [jwks-url]  Offline check of a get_receipt result or compact JWS.
 *
 * Each check prints "ok N" or "not ok N" and the exit code is 0 only when all
 * pass. Default endpoint: https://mcp-test.attesso.com/mcp.
 */
import { createPublicKey, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const DEFAULT_ENDPOINT = 'https://mcp-test.attesso.com/mcp';
const REQUIRED_TOOLS = ['request_spend', 'approval_status', 'authorize_action', 'commit_action', 'get_receipt'];
const REQUIRED_EVENTS = [
  'mandate.created',
  'approval_session.created',
  'approval_session.used',
  'mandate.approved',
  'authorization.created',
  'authorization.committed',
  'mandate.consumed',
];

let checks = 0;
let failures = 0;

function check(name, condition, detail = '') {
  checks += 1;
  if (condition) {
    console.log(`ok ${checks} ${name}`);
  } else {
    failures += 1;
    console.log(`not ok ${checks} ${name}${detail ? ' - ' + detail : ''}`);
  }
}

async function fetchJson(url, init) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(15000) });
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = null;
  }
  return { response, text, body };
}

function decodeJwtPart(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

async function protocol(endpoint) {
  const url = new URL(endpoint);
  const metadataUrl = `${url.origin}/.well-known/oauth-protected-resource/mcp`;
  const jwksUrl = `${url.origin}/.well-known/jwks.json`;

  const challenge = await fetchJson(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
  });
  const header = challenge.response.headers.get('www-authenticate') ?? '';
  check(
    'no token answers 401 with its own resource metadata challenge',
    challenge.response.status === 401 && header.includes(`resource_metadata="${metadataUrl}"`),
    `got ${challenge.response.status} ${JSON.stringify(header)}`,
  );

  const metadata = await fetchJson(metadataUrl);
  check('protected resource metadata names this endpoint', metadata.response.ok && metadata.body?.resource === endpoint);
  check(
    'metadata requires user:org:read',
    Array.isArray(metadata.body?.scopes_supported) && metadata.body.scopes_supported.includes('user:org:read'),
  );

  const jwks = await fetchJson(jwksUrl);
  const keys = Array.isArray(jwks.body?.keys) ? jwks.body.keys : [];
  check(
    'published verification keys answer with EC keys',
    jwks.response.ok && keys.length > 0 && keys.every((key) => key.kty === 'EC' && key.crv === 'P-256'),
  );
}

async function rpc(endpoint, token, method, params = {}) {
  const { response, text, body } = await fetchJson(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': '2025-06-18',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (body) return { response, message: body };
  const line = text
    .split(/\r?\n/)
    .filter((entry) => entry.startsWith('data: '))
    .pop();
  return { response, message: line ? JSON.parse(line.slice('data: '.length)) : null };
}

async function tools(endpoint, token) {
  const listed = await rpc(endpoint, token, 'tools/list');
  const names = (listed.message?.result?.tools ?? []).map((tool) => tool.name).sort();
  check(
    'tools/list returns exactly the five intent tools',
    JSON.stringify(names) === JSON.stringify([...REQUIRED_TOOLS].sort()),
    `got ${JSON.stringify(names)}`,
  );
  const initialized = await rpc(endpoint, token, 'initialize', {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'attesso-mcp-tdd', version: '1' },
  });
  check(
    'initialize names the attesso-mcp server',
    initialized.message?.result?.serverInfo?.name === 'attesso-mcp',
  );
}

function signingInput(envelope) {
  return Buffer.from(`${envelope.protected}.${envelope.payload}`, 'ascii');
}

async function verifySignature(envelope, jwksUrl) {
  const header = decodeJwtPart(envelope.protected);
  const jwks = await fetchJson(jwksUrl);
  const keys = Array.isArray(jwks.body?.keys) ? jwks.body.keys : [];
  const key = keys.find((candidate) => candidate.kid === header.kid);
  if (header.alg !== 'ES256' || !key) return false;
  return verify(
    'sha256',
    signingInput(envelope),
    { key: createPublicKey({ key, format: 'jwk' }), dsaEncoding: 'ieee-p1363' },
    Buffer.from(envelope.signature, 'base64url'),
  );
}

async function receipt(file, explicitJwks) {
  const raw = await readFile(file, 'utf8');
  let envelope;
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    envelope = parsed.protected ? parsed : null;
  } else if (trimmed.split('.').length === 3) {
    const [protectedPart, payload, signature] = trimmed.split('.');
    envelope = { protected: protectedPart, payload, signature };
  }
  check('receipt is a signed envelope', Boolean(envelope?.protected && envelope?.payload && envelope?.signature));

  const jwksUrl = explicitJwks ?? JSON.parse(trimmed.startsWith('{') ? trimmed : '{}').jwks_url;
  check('a JWKS URL is known', Boolean(jwksUrl));

  check('signature verifies with the published key', await verifySignature(envelope, jwksUrl));

  const payload = decodeJwtPart(envelope.payload);
  check('payload schema is attesso.evidence.v1', payload.schema === 'attesso.evidence.v1');
  const events = Array.isArray(payload.events) ? payload.events : [];
  const types = events.map((event) => event.type);
  let cursor = 0;
  for (const required of REQUIRED_EVENTS) {
    cursor = types.indexOf(required, cursor);
    if (cursor === -1) break;
    cursor += 1;
  }
  check(
    'the committed lifecycle events are present in order',
    cursor !== -1 && types[0] === 'mandate.created' && types.includes('mandate.consumed'),
    `got ${JSON.stringify(types)}`,
  );

  const tampered = {
    ...envelope,
    payload: Buffer.from(
      Buffer.from(envelope.payload, 'base64url').toString('utf8').replace('"schema"', '"schemb"'),
    ).toString('base64url'),
  };
  check('a tampered copy fails verification', !(await verifySignature(tampered, jwksUrl)));
}

const [command, ...args] = process.argv.slice(2);
try {
  if (command === 'protocol') {
    await protocol(args[0] ?? DEFAULT_ENDPOINT);
  } else if (command === 'tools') {
    const token = process.env.ATTESSO_MCP_TOKEN;
    check('ATTESSO_MCP_TOKEN is set', Boolean(token));
    if (token) await tools(args[0] ?? DEFAULT_ENDPOINT, token);
  } else if (command === 'receipt') {
    if (!args[0]) throw new Error('receipt needs a file path');
    await receipt(args[0], args[1]);
  } else {
    console.error('Usage: mcp-tdd.mjs protocol|tools [endpoint] | receipt <file> [jwks-url]');
    process.exitCode = 2;
  }
} catch (error) {
  check('the command ran', false, error instanceof Error ? error.message : String(error));
}
if (failures > 0) process.exitCode = 1;
