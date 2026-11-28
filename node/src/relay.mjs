import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { DeviceLease, sha256, assertPrivateDir } from './device-lease.mjs';

export const RESPONSE_HEADERS = {
  'Content-Type': 'application/json',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store',
};
const MAX_EXPIRY_MS = 5 * 60 * 1000;

export function redact(value) {
  return String(value).replace(/Bearer(?:%20|\s+)[^\s"',;]+/gi, 'Bearer [redacted]')
    .replace(/(:\/\/[^/\s:@]+:)[^@\s/]+@/gi, '$1[redacted]@')
    .replace(/(["']?[\w-]*(?:token|secret|password|api[_-]?key|authorization)[\w-]*["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}]+)/gi, '$1[redacted]');
}
const equal = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
};
function allowlist(value, label) {
  const items = (Array.isArray(value) ? value : String(value || '').split(',')).map(item => String(item).trim()).filter(Boolean);
  if (!items.length) throw new Error(`${label} required`);
  return items;
}
export function configFromEnv(env = process.env) {
  if (!env.RELAY_AUTH_TOKEN_FILE || !env.RELAY_HMAC_SECRET_FILE) throw new Error('relay secrets required');
  if (!env.AGENT_ZENTRALE_WORKER_ID) throw new Error('worker id required');
  return {
    tokenFile: env.RELAY_AUTH_TOKEN_FILE,
    hmacSecretFile: env.RELAY_HMAC_SECRET_FILE,
    projects: allowlist(env.RELAY_ALLOWED_PROJECTS, 'RELAY_ALLOWED_PROJECTS'),
    targets: allowlist(env.RELAY_ALLOWED_TARGETS, 'RELAY_ALLOWED_TARGETS'),
    stateDir: env.RELAY_STATE_DIR || 'runs/relay',
    leaseDir: env.LEASE_DIR || 'leases',
    owner: env.AGENT_ZENTRALE_WORKER_ID,
    maxExpiryMs: Number(env.RELAY_MAX_EXPIRY_MS || MAX_EXPIRY_MS),
    maxReservations: Number(env.RELAY_MAX_RESERVATIONS || 10000),
  };
}
function readSecret(file) {
  const info = fs.lstatSync(file);
  if (info.isSymbolicLink()) throw new Error('credential symlink rejected');
  if ((info.mode & 0o077) !== 0) throw new Error('credential file must be mode 0600');
  let text = fs.readFileSync(file, 'utf8');
  if (text.endsWith('\n')) text = text.slice(0, -1);
  if (text.endsWith('\r')) text = text.slice(0, -1);
  if (text.length < 32 || /[\s\u0000]/.test(text)) throw new Error('weak credential');
  return text;
}
export function isLoopbackHost(host) {
  const value = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (value === 'localhost' || value === '::1') return true;
  const parts = value.split('.');
  if (parts.length !== 4 || parts[0] !== '127') return false;
  return parts.every(part => /^\d+$/.test(part) && Number(part) <= 255);
}
export function createRelay(config, deliver) {
  if (!config.owner) throw new Error('worker id required');
  const projects = allowlist(config.projects, 'projects');
  const targets = allowlist(config.targets, 'targets');
  const bearerSecret = readSecret(config.tokenFile);
  const hmacSecret = readSecret(config.hmacSecretFile);
  if (equal(bearerSecret, hmacSecret)) throw new Error('bearer and hmac secrets must differ');
  const maxExpiryMs = Number(config.maxExpiryMs ?? MAX_EXPIRY_MS);
  const maxReservations = Number(config.maxReservations ?? 10000);
  if (!Number.isFinite(maxExpiryMs) || maxExpiryMs <= 0 || maxExpiryMs > MAX_EXPIRY_MS) throw new Error('expiry cap must be at most 5 minutes');
  if (!Number.isInteger(maxReservations) || maxReservations < 1) throw new Error('reservation cap required');
  assertPrivateDir(config.stateDir);
  assertPrivateDir(config.leaseDir);
  return async (raw, headers = {}) => {
    const bearer = typeof headers.authorization === 'string' ? headers.authorization : '';
    const signature = typeof headers['x-signature-sha256'] === 'string' ? headers['x-signature-sha256'] : '';
    const expected = createHmac('sha256', hmacSecret).update(raw).digest('hex');
    if (!equal(bearer, `Bearer ${bearerSecret}`) && !equal(signature, expected)) return { status: 401, error: 'unauthorized' };
    let delivery;
    try {
      delivery = JSON.parse(raw);
      const keys = ['event_id', 'project', 'prompt', 'prompt_sha256', 'expires_at', 'target'];
      if (!delivery || Array.isArray(delivery) || Object.keys(delivery).length !== keys.length || keys.some(key => typeof delivery[key] !== 'string' || !delivery[key])) throw Error();
      const expires = Date.parse(delivery.expires_at);
      if (!projects.includes(delivery.project) || !targets.includes(delivery.target) || !Number.isFinite(expires) || expires <= Date.now() || expires > Date.now() + maxExpiryMs || !equal(sha256(delivery.prompt), delivery.prompt_sha256)) throw Error();
    } catch { return { status: 400, error: 'invalid delivery' }; }
    const file = path.join(config.stateDir, `${sha256(delivery.event_id)}.json`);
    if (!fs.existsSync(file) && fs.readdirSync(config.stateDir).filter(name => name.endsWith('.json')).length >= maxReservations) {
      return { status: 429, error: 'reservation limit' };
    }
    let fd;
    try { fd = fs.openSync(file, 'wx', 0o600); }
    catch (error) { if (error.code === 'EEXIST') return { status: 200, result: 'duplicate' }; throw Error('reservation failed'); }
    const persist = status => {
      fs.ftruncateSync(fd, 0);
      fs.writeSync(fd, JSON.stringify({ status, event_hash: sha256(delivery.event_id), prompt_sha256: delivery.prompt_sha256 }), 0, 'utf8');
      fs.fsyncSync(fd);
    };
    let lease, timer;
    const controller = new AbortController();
    try {
      persist('reserved');
      lease = new DeviceLease(config.leaseDir, delivery.target, config.owner).acquire();
      timer = setInterval(() => { try { lease.renew(); } catch { controller.abort(); } }, 10000);
      await deliver(delivery, controller.signal);
      if (controller.signal.aborted) throw Error('lease lost');
      lease.renew();
      persist('delivered');
      return { status: 200, result: 'delivered' };
    } catch {
      persist('needs_review');
      return { status: 409, error: 'delivery requires review' };
    } finally {
      clearInterval(timer);
      if (lease) { try { lease.release(); } catch { /* lost ownership */ } }
      fs.closeSync(fd);
    }
  };
}
function send(res, status, body) {
  res.writeHead(status, RESPONSE_HEADERS).end(body);
}
export async function handleRequest(relay, req, res, options = {}) {
  const failures = options.failures || new Map();
  const maxFailures = options.maxFailures ?? 30;
  const ip = req.socket?.remoteAddress || 'local';
  const now = Date.now();
  const recent = (failures.get(ip) || []).filter(time => now - time < 60000);
  const mark = () => {
    recent.push(Date.now());
    if (failures.size > 10000) failures.clear();
    failures.set(ip, recent);
  };
  try {
    if (recent.length >= maxFailures) {
      failures.set(ip, recent);
      send(res, 429, '{"error":"rate limited"}');
      return;
    }
    if (req.method !== 'POST' || req.url !== '/delivery') { send(res, 404, '{"error":"not found"}'); return; }
    if (!req.headers?.authorization && !req.headers?.['x-signature-sha256']) {
      mark();
      send(res, 401, '{"error":"unauthorized"}');
      return;
    }
    let size = 0;
    const chunks = [];
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 1024 * 1024) { send(res, 413, '{"error":"payload too large"}'); return; }
      chunks.push(chunk);
    }
    const result = await relay(Buffer.concat(chunks), req.headers);
    if (result.status === 401) mark();
    send(res, result.status, JSON.stringify(result));
  } catch {
    send(res, 500, '{"error":"relay failed"}');
  }
}
export function createServer(relay, options = {}) {
  const failures = new Map();
  return http.createServer((req, res) => handleRequest(relay, req, res, { ...options, failures }));
}
export function listenRelay(relay, env = process.env) {
  const host = env.RELAY_HOST || '127.0.0.1';
  const port = Number(env.RELAY_PORT || 8080);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('invalid relay port');
  const cert = env.RELAY_TLS_CERT_FILE;
  const key = env.RELAY_TLS_KEY_FILE;
  if ((cert && !key) || (key && !cert)) throw new Error('TLS cert and key are both required');
  if (!isLoopbackHost(host) && !(cert && key)) throw new Error('TLS required beyond loopback');
  const server = cert
    ? https.createServer({ cert: fs.readFileSync(cert), key: fs.readFileSync(key) }, (req, res) => handleRequest(relay, req, res))
    : createServer(relay);
  return server.listen(port, host);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const relay = createRelay(configFromEnv(), async () => { throw Error('configure a deliver adapter'); });
  listenRelay(relay);
}
