import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
export const sha256 = value => createHash('sha256').update(value).digest('hex');
export class DeviceLease {
  constructor(directory, resource, owner, ttl = 60, clock = () => Date.now() / 1000) {
    if (!Number.isFinite(ttl) || ttl <= 0) throw new Error('positive TTL required');
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.path = path.join(directory, `${sha256(resource)}.json`);
    this.guard = this.path.replace(/\.json$/, '.guard');
    Object.assign(this, { owner, ttl, clock, token: randomBytes(32).toString('hex') });
  }
  locked(fn) {
    fs.mkdirSync(this.guard, { mode: 0o700 });
    try { return fn(); } finally { fs.rmdirSync(this.guard); }
  }
  read() {
    try { return JSON.parse(fs.readFileSync(this.path, 'utf8')); }
    catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  }
  record() { return { owner: this.owner, token_hash: sha256(this.token), expires_at: this.clock() + this.ttl }; }
  acquire() {
    return this.locked(() => {
      const old = this.read();
      if (old) {
        if (old.expires_at > this.clock()) throw new Error('resource occupied');
        fs.unlinkSync(this.path);
      }
      const fd = fs.openSync(this.path, 'wx', 0o600);
      try { fs.writeFileSync(fd, JSON.stringify(this.record())); } finally { fs.closeSync(fd); }
      return this;
    });
  }
  owned() {
    const r = this.read();
    if (!r || r.owner !== this.owner || r.expires_at <= this.clock() ||
        !timingSafeEqual(Buffer.from(r.token_hash), Buffer.from(sha256(this.token)))) throw new Error('lease lost');
  }
  renew() { this.locked(() => { this.owned(); fs.writeFileSync(this.path, JSON.stringify(this.record())); }); }
  release() { this.locked(() => { this.owned(); fs.unlinkSync(this.path); }); }
}
