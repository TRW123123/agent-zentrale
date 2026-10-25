import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { DeviceLease, sha256 } from './device-lease.mjs';

export function redact(value) {
  return String(value).replace(/Bearer\s+[^\s"',;]+/gi, 'Bearer [redacted]')
    .replace(/(["']?[\w-]*(?:token|secret|password|api[_-]?key|authorization)[\w-]*["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}]+)/gi, '$1[redacted]');
}
const equal = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
export function configFromEnv(env = process.env) {
  return { tokenFile: env.RELAY_AUTH_TOKEN_FILE, projects: (env.RELAY_ALLOWED_PROJECTS || '').split(',').filter(Boolean),
    stateDir: env.RELAY_STATE_DIR || 'runs/relay', leaseDir: env.LEASE_DIR || 'leases', owner: env.AGENT_ZENTRALE_WORKER_ID || 'worker-example' };
}
export function createRelay(config, deliver) {
  const secret = fs.readFileSync(config.tokenFile, 'utf8').trim();
  if (!secret) throw new Error('empty relay credential');
  fs.mkdirSync(config.stateDir, { recursive: true, mode: 0o700 });
  return async (raw, headers = {}) => {
    const bearer = headers.authorization || '';
    const signature = headers['x-signature-sha256'] || '';
    const expected = createHmac('sha256', secret).update(raw).digest('hex');
    if (!equal(bearer, `Bearer ${secret}`) && !equal(signature, expected)) return { status: 401, error: 'unauthorized' };
    let delivery;
    try {
      delivery = JSON.parse(raw);
      const keys = ['event_id', 'project', 'prompt', 'prompt_sha256', 'expires_at', 'target'];
      if (!delivery || Array.isArray(delivery) || Object.keys(delivery).length !== keys.length || keys.some(k => typeof delivery[k] !== 'string' || !delivery[k])) throw Error();
      if (!config.projects.includes(delivery.project) || !Number.isFinite(Date.parse(delivery.expires_at)) || Date.parse(delivery.expires_at) <= Date.now() ||
          !equal(sha256(delivery.prompt), delivery.prompt_sha256)) throw Error();
      if (config.targets && !config.targets.includes(delivery.target)) throw Error();
    } catch { return { status: 400, error: 'invalid delivery' }; }
    const file = path.join(config.stateDir, `${sha256(delivery.event_id)}.json`);
    let fd;
    try { fd = fs.openSync(file, 'wx', 0o600); }
    catch (e) { if (e.code === 'EEXIST') return { status: 200, result: 'duplicate' }; throw Error('reservation failed'); }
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
export function createServer(relay) {
  return http.createServer(async (req, res) => {
    let size = 0; const chunks = [];
    try {
      if (req.method !== 'POST' || req.url !== '/delivery') { res.writeHead(404).end(); return; }
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 1024 * 1024) { res.writeHead(413).end(); return; }
        chunks.push(chunk);
      }
      const result = await relay(Buffer.concat(chunks), req.headers);
      res.writeHead(result.status, { 'Content-Type': 'application/json' }).end(JSON.stringify(result));
    } catch { res.writeHead(500).end('{"error":"relay failed"}'); }
  });
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const relay = createRelay(configFromEnv(), async () => { throw Error('configure a deliver adapter'); });
  createServer(relay).listen(Number(process.env.RELAY_PORT || 8080), process.env.RELAY_HOST || '127.0.0.1');
}
