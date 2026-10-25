import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { DeviceLease, sha256 } from '../src/device-lease.mjs';
import { createRelay, redact } from '../src/relay.mjs';
import { acquireQueued } from '../src/device-lock-queue.mjs';

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-zentrale-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const tokenFile = path.join(dir, 'credential'); fs.writeFileSync(tokenFile, 'example-secret', { mode: 0o600 });
  return { tokenFile, stateDir: path.join(dir, 'events'), leaseDir: path.join(dir, 'leases'), projects: ['demo-project'], owner: 'worker-example' };
}
function delivery(extra = {}) {
  return JSON.stringify({ event_id: 'event-example', project: 'demo-project', prompt: 'Check the example screen.', prompt_sha256: sha256('Check the example screen.'), expires_at: new Date(Date.now() + 60000).toISOString(), target: 'phone-example', ...extra });
}
const auth = { authorization: 'Bearer example-secret' };
test('authentication, schema, hashes, expiry and allowlist', async t => {
  let count = 0; const relay = createRelay(fixture(t), async () => count++);
  assert.equal((await relay(delivery())).status, 401);
  assert.equal((await relay(delivery(), { authorization: 'Bearer bad' })).status, 401);
  for (const change of [{ prompt_sha256: 'bad' }, { expires_at: '2000-01-01T00:00:00Z' }, { expires_at: 'bad' }, { project: 'unknown' }, { prompt: 123 }]) {
    assert.equal((await relay(delivery(change), auth)).status, 400);
  }
  assert.equal((await relay(delivery(), auth)).result, 'delivered'); assert.equal(count, 1);
});
test('HMAC covers raw body', async t => {
  const relay = createRelay(fixture(t), async () => {}); const raw = delivery();
  const signature = createHmac('sha256', 'example-secret').update(raw).digest('hex');
  assert.equal((await relay(raw + ' ', { 'x-signature-sha256': signature })).status, 401);
  assert.equal((await relay(raw, { 'x-signature-sha256': signature })).result, 'delivered');
});
test('concurrent duplicate reservations deliver exactly once; no prompt on disk', async t => {
  const config = fixture(t); let count = 0;
  const relay = createRelay(config, async () => { count++; await new Promise(r => setTimeout(r, 20)); });
  const results = await Promise.all(Array.from({ length: 20 }, () => relay(delivery(), auth)));
  assert.equal(count, 1); assert.equal(results.filter(r => r.result === 'duplicate').length, 19);
  const file = path.join(config.stateDir, fs.readdirSync(config.stateDir)[0]);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.ok(!fs.readFileSync(file, 'utf8').includes('Check the example screen.'));
});
test('uncertain delivery remains reserved for review', async t => {
  const relay = createRelay(fixture(t), async () => { throw Error('password=hidden'); });
  assert.equal((await relay(delivery(), auth)).status, 409);
  assert.equal((await relay(delivery(), auth)).result, 'duplicate');
});
test('lease permissions, hash, owner, renewal and expiry', t => {
  const config = fixture(t); let now = 100;
  const a = new DeviceLease(config.leaseDir, 'phone-example', 'worker-a', 60, () => now).acquire();
  assert.equal(fs.statSync(config.leaseDir).mode & 0o777, 0o700);
  assert.equal(fs.statSync(a.path).mode & 0o777, 0o600);
  assert.ok(!fs.readFileSync(a.path, 'utf8').includes(a.token));
  const b = new DeviceLease(config.leaseDir, 'phone-example', 'worker-b', 60, () => now);
  assert.throws(() => b.acquire()); assert.throws(() => b.release()); assert.throws(() => b.renew());
  a.renew(); now = 161; b.acquire(); assert.throws(() => a.release()); assert.throws(() => a.renew()); b.release();
});
test('queue waits for occupied device and hands off', async t => {
  const config = fixture(t);
  const first = new DeviceLease(config.leaseDir, 'phone-example', 'worker-a').acquire();
  const waiting = acquireQueued(config.leaseDir, 'phone-example', 'worker-b', { timeout: 1000 });
  setTimeout(() => first.release(), 40);
  const next = await waiting; next.release();
});
test('redaction', () => {
  for (const s of ['Bearer hidden', 'lease_token=hidden', '{"password":"hidden"}']) assert.ok(!redact(s).includes('hidden'));
});

test('stale guards recover while fresh live guards stay busy', t => {
  const config = fixture(t);
  const child = spawnSync(process.execPath, ['-e', '']);
  assert.equal(child.status, 0);
  for (const kind of ['dead', 'old', 'live', 'missing']) {
    const lease = new DeviceLease(config.leaseDir, kind, 'worker', 60, () => 100, 5);
    fs.mkdirSync(lease.guard, { mode: 0o700 });
    const owner = { pid: kind === 'dead' ? child.pid : process.pid,
      hostname: kind === 'old' ? 'foreign-host' : os.hostname(),
      nonce: 'previous', created_at: kind === 'old' ? 90 : 100 };
    if (kind === 'missing') fs.utimesSync(lease.guard, 90, 90);
    else fs.writeFileSync(path.join(lease.guard, 'owner.json'), JSON.stringify(owner));
    if (kind === 'live') {
      assert.throws(() => lease.acquire(), /lease mutation busy/);
      assert.deepEqual(JSON.parse(fs.readFileSync(path.join(lease.guard, 'owner.json'))), owner);
    } else {
      lease.acquire();
      assert.equal(fs.existsSync(lease.guard), false);
      lease.release();
    }
  }
});
test('guard replaced during stale check survives', t => {
  class ReplacingLease extends DeviceLease {
    guardStale() {
      const stale = super.guardStale();
      fs.renameSync(this.guard, this.guard + '.previous');
      fs.mkdirSync(this.guard, { mode: 0o700 });
      fs.writeFileSync(path.join(this.guard, 'owner.json'), JSON.stringify({ nonce: 'fresh', created_at: 100 }));
      return stale;
    }
  }
  const lease = new ReplacingLease(fixture(t).leaseDir, 'guard-test', 'worker', 60, () => 100, 5);
  fs.mkdirSync(lease.guard, { mode: 0o700 });
  fs.writeFileSync(path.join(lease.guard, 'owner.json'), JSON.stringify({ nonce: 'old', created_at: 90 }));
  assert.throws(() => lease.acquire(), /lease mutation busy/);
  assert.ok(fs.statSync(lease.guard).isDirectory());
  assert.equal(JSON.parse(fs.readFileSync(path.join(lease.guard, 'owner.json'))).nonce, 'fresh');
  assert.equal(fs.existsSync(lease.path), false);
});
test('guard owner permissions and nonce checked on cleanup', t => {
  const lease = new DeviceLease(fixture(t).leaseDir, 'guard-test', 'worker');
  let ownerPath;
  lease.locked(() => {
    ownerPath = path.join(lease.guard, 'owner.json');
    assert.equal(fs.statSync(ownerPath).mode & 0o777, 0o600);
    assert.equal(fs.statSync(lease.guard).mode & 0o777, 0o700);
    const owner = JSON.parse(fs.readFileSync(ownerPath));
    assert.equal(owner.pid, process.pid);
    assert.equal(owner.hostname, os.hostname());
    assert.ok(owner.nonce);
    owner.nonce = 'replacement';
    fs.writeFileSync(ownerPath, JSON.stringify(owner));
  });
  assert.equal(fs.existsSync(ownerPath), true);
});
