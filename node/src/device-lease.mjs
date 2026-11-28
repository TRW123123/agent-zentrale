import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { randomBytes, createHash, timingSafeEqual } from 'node:crypto';
export const sha256 = value => createHash('sha256').update(value).digest('hex');
export function assertPrivateDir(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  if ((fs.statSync(directory).mode & 0o077) !== 0) throw new Error('directory must not be group or world accessible');
}
function writePrivate(target, text) {
  const tmp = `${target}.tmp-${randomBytes(8).toString('hex')}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, text);
    fs.fsyncSync(fd);
  } catch (error) {
    fs.closeSync(fd);
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
    throw error;
  }
  fs.closeSync(fd);
  fs.renameSync(tmp, target);
  const dir = fs.openSync(path.dirname(target), 'r');
  try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
}
export class DeviceLease {
  constructor(directory, resource, owner, ttl = 60, clock = () => Date.now() / 1000, guardStaleSeconds = Number(process.env.LEASE_GUARD_STALE_SECONDS ?? 10)) {
    if (!Number.isFinite(ttl) || ttl <= 0) throw new Error('positive TTL required');
    if (!Number.isFinite(guardStaleSeconds) || guardStaleSeconds <= 0) throw new Error('positive guard stale timeout required');
    this.guardStaleSeconds = guardStaleSeconds;
    assertPrivateDir(directory);
    this.path = path.join(directory, `${sha256(resource)}.json`);
    this.guard = this.path.replace(/\.json$/, '.guard');
    Object.assign(this, { owner, ttl, clock, token: randomBytes(32).toString('hex') });
  }
  guardOwner(guard = this.guard) {
    try { return JSON.parse(fs.readFileSync(path.join(guard, 'owner.json'), 'utf8')); }
    catch (e) { if (e instanceof SyntaxError || e.code) return null; throw e; }
  }
  guardIdentity(guard) {
    try {
      const stat = fs.statSync(guard, { bigint: true });
      return [stat.dev, stat.ino, this.guardOwner(guard)?.nonce];
    } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  }
  guardStale() {
    const owner = this.guardOwner();
    if (owner && typeof owner === 'object' && !Array.isArray(owner)) {
      if (owner.hostname === os.hostname() && Number.isInteger(owner.pid) && owner.pid > 0) {
        try { process.kill(owner.pid, 0); return false; }
        catch (e) { if (e.code === 'ESRCH') return true; if (e.code === 'EPERM') return false; throw e; }
      }
      if (Number.isFinite(owner.created_at) && this.clock() - owner.created_at > this.guardStaleSeconds) return true;
      if (Number.isFinite(owner.created_at)) return false;
    }
    try { return this.clock() - fs.statSync(this.guard).mtimeMs / 1000 > this.guardStaleSeconds; }
    catch (e) { if (e.code === 'ENOENT') return false; throw e; }
  }
  locked(fn) {
    const nonce = randomBytes(16).toString('hex');
    try { fs.mkdirSync(this.guard, { mode: 0o700 }); }
    catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const identity = this.guardIdentity(this.guard);
      if (!identity || !this.guardStale()) throw new Error('lease mutation busy');
      const stale = this.guard + '.stale-' + randomBytes(16).toString('hex');
      try { fs.renameSync(this.guard, stale); }
      catch (e) { if (e.code === 'ENOENT') throw new Error('lease mutation busy'); throw e; }
      const renamed = this.guardIdentity(stale);
      if (!renamed || identity.some((value, i) => value !== renamed[i])) {
        try {
          try { fs.lstatSync(this.guard); }
          catch (e) { if (e.code === 'ENOENT') fs.renameSync(stale, this.guard); }
        } catch {}
        throw new Error('lease mutation busy');
      }
      fs.rmSync(stale, { recursive: true });
      try { fs.mkdirSync(this.guard, { mode: 0o700 }); }
      catch (e) { if (e.code === 'EEXIST') throw new Error('lease mutation busy'); throw e; }
    }
    try {
      const fd = fs.openSync(path.join(this.guard, 'owner.json'), 'wx', 0o600);
      try {
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, hostname: os.hostname(), nonce, created_at: this.clock() }));
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      return fn();
    } finally {
      if (this.guardOwner()?.nonce === nonce) {
        fs.unlinkSync(path.join(this.guard, 'owner.json'));
        fs.rmdirSync(this.guard);
      }
    }
  }
  read() {
    let text;
    try { text = fs.readFileSync(this.path, 'utf8'); }
    catch (e) { if (e.code === 'ENOENT') return null; throw e; }
    try {
      const data = JSON.parse(text);
      if (!data || typeof data !== 'object' || Array.isArray(data)) throw new SyntaxError('bad lease');
      return data;
    } catch (e) {
      if (e instanceof SyntaxError) {
        try { fs.renameSync(this.path, `${this.path}.corrupt-${randomBytes(4).toString('hex')}`); } catch { /* already moved */ }
        const error = new Error('corrupt lease record');
        error.code = 'ECORRUPT';
        throw error;
      }
      throw e;
    }
  }
  record() { return { owner: this.owner, token_hash: sha256(this.token), expires_at: this.clock() + this.ttl }; }
  acquire() {
    return this.locked(() => {
      const old = this.read();
      if (old) {
        if (old.expires_at > this.clock()) throw new Error('resource occupied');
        fs.unlinkSync(this.path);
      }
      writePrivate(this.path, JSON.stringify(this.record()));
      return this;
    });
  }
  owned() {
    const record = this.read();
    const expected = sha256(this.token);
    const actual = record && typeof record.token_hash === 'string' ? record.token_hash : '';
    const left = Buffer.from(actual);
    const right = Buffer.from(expected);
    if (!record || record.owner !== this.owner || typeof record.expires_at !== 'number' || record.expires_at <= this.clock() || left.length !== right.length || !timingSafeEqual(left, right)) {
      throw new Error('lease lost');
    }
  }
  renew() { this.locked(() => { this.owned(); writePrivate(this.path, JSON.stringify(this.record())); }); }
  release() { this.locked(() => { this.owned(); fs.unlinkSync(this.path); }); }
}
