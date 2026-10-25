import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { DeviceLease, sha256 } from './device-lease.mjs';
import { setTimeout as delay } from 'node:timers/promises';

// FIFO among nonexpired tickets, with lexical random tie breaking.
export async function acquireQueued(directory, resource, owner, { timeout = 30000, ttl = 60, signal } = {}) {
  const queue = path.join(directory, `${sha256(resource)}.queue`);
  fs.mkdirSync(queue, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + timeout;
  const ticket = `${String(Date.now()).padStart(16, '0')}-${randomBytes(16).toString('hex')}.json`;
  const file = path.join(queue, ticket);
  const fd = fs.openSync(file, 'wx', 0o600);
  try { fs.writeFileSync(fd, JSON.stringify({ expires_at: deadline })); } finally { fs.closeSync(fd); }
  try {
    while (Date.now() < deadline) {
      signal?.throwIfAborted();
      const entries = fs.readdirSync(queue).filter(n => n.endsWith('.json')).sort();
      for (const name of entries) {
        try { if (JSON.parse(fs.readFileSync(path.join(queue, name))).expires_at < Date.now()) fs.unlinkSync(path.join(queue, name)); }
        catch (e) { if (e.code !== 'ENOENT') throw e; }
      }
      if (fs.readdirSync(queue).filter(n => n.endsWith('.json')).sort()[0] === ticket) {
        try { return new DeviceLease(directory, resource, owner, ttl).acquire(); }
        catch (e) { if (!['EEXIST'].includes(e.code) && e.message !== 'resource occupied') throw e; }
      }
      await delay(25, undefined, { signal });
    }
    throw Error('queue timeout');
  } finally { fs.rmSync(file, { force: true }); }
}
