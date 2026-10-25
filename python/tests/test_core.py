import hashlib
import json
import os
from pathlib import Path
import tempfile
import socket
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace
from agent_zentrale.errors import *
from agent_zentrale.lease import Lease
from agent_zentrale.client import Client
from agent_zentrale.browser_runner import validate_spec
from agent_zentrale.worker import run_once, spec_hash

class ErrorTests(unittest.TestCase):
    def test_classification(self):
        for code, cls in [(401, AuthError), (403, AuthError), (409, ConflictError), (410, LeaseLostError), (429, RetryableError), (503, RetryableError), (400, PermanentError)]:
            self.assertIs(classify_http(code), cls)
    def test_redaction(self):
        for text in ['Bearer example-sensitive', 'lease_token=example-sensitive', 'password="example-sensitive"', '{"api_key":"example-sensitive"}', "secret='example-sensitive'"]:
            self.assertNotIn('example-sensitive', redact(text))

class LeaseTests(unittest.TestCase):
    def test_permissions_ownership_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            now = [100]
            directory = Path(d) / 'leases'
            a = Lease(directory, 'phone-example', 'worker-a', clock=lambda: now[0]).acquire()
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual(a.path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(a.token, a.path.read_text())
            b = Lease(directory, 'phone-example', 'worker-b', clock=lambda: now[0])
            with self.assertRaises(ConflictError): b.acquire()
            with self.assertRaises(LeaseLostError): b.release()
            with self.assertRaises(LeaseLostError): b.renew()
            a.renew()
            now[0] = 161
            b.acquire()
            with self.assertRaises(LeaseLostError): a.release()
            with self.assertRaises(LeaseLostError): a.renew()
            b.release()
    def test_guard_recovery(self):
        child = subprocess.Popen([sys.executable, '-c', 'pass'])
        child.wait()
        for kind in ['dead', 'old', 'live', 'missing']:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                lease = Lease(d, 'guard-test', 'worker', clock=lambda: 100, guard_stale_seconds=5)
                lease.guard.mkdir(mode=0o700)
                if kind == 'missing':
                    os.utime(lease.guard, (90, 90))
                else:
                    owner = {'pid': child.pid if kind == 'dead' else os.getpid(),
                             'hostname': 'foreign-host' if kind == 'old' else socket.gethostname(),
                             'nonce': 'previous', 'created_at': 90 if kind == 'old' else 100}
                    (lease.guard / 'owner.json').write_text(json.dumps(owner))
                if kind == 'live':
                    with self.assertRaisesRegex(ConflictError, 'lease mutation busy'): lease.acquire()
                    self.assertEqual(json.loads((lease.guard / 'owner.json').read_text()), owner)
                else:
                    lease.acquire()
                    self.assertFalse(lease.guard.exists())
                    lease.release()

    def test_guard_replaced_during_stale_check_survives(self):
        class ReplacingLease(Lease):
            def _guard_stale(self):
                stale = super()._guard_stale()
                self.guard.rename(self.guard.with_name('previous.guard'))
                self.guard.mkdir(mode=0o700)
                (self.guard / 'owner.json').write_text(json.dumps({'nonce': 'fresh', 'created_at': 100}))
                return stale

        with tempfile.TemporaryDirectory() as d:
            lease = ReplacingLease(d, 'guard-test', 'worker', clock=lambda: 100, guard_stale_seconds=5)
            lease.guard.mkdir(mode=0o700)
            (lease.guard / 'owner.json').write_text(json.dumps({'nonce': 'old', 'created_at': 90}))
            with self.assertRaisesRegex(ConflictError, 'lease mutation busy'): lease.acquire()
            self.assertTrue(lease.guard.is_dir())
            self.assertEqual(json.loads((lease.guard / 'owner.json').read_text())['nonce'], 'fresh')
            self.assertFalse(lease.path.exists())

    def test_guard_owner_permissions_and_nonce(self):
        with tempfile.TemporaryDirectory() as d:
            lease = Lease(d, 'guard-test', 'worker')
            with lease._locked():
                owner_path = lease.guard / 'owner.json'
                self.assertEqual(owner_path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(lease.guard.stat().st_mode & 0o777, 0o700)
                owner = json.loads(owner_path.read_text())
                self.assertEqual(owner['pid'], os.getpid())
                self.assertEqual(owner['hostname'], socket.gethostname())
                self.assertTrue(owner['nonce'])
                owner['nonce'] = 'replacement'
                owner_path.write_text(json.dumps(owner))
            self.assertTrue(owner_path.exists())

    def test_context(self):
        with tempfile.TemporaryDirectory() as d:
            with Lease(d, 'login-example', 'worker') as lease: self.assertTrue(lease.path.exists())
            self.assertFalse(lease.path.exists())
    def test_parallel_acquire(self):
        with tempfile.TemporaryDirectory() as d:
            winners = []
            def attempt():
                try: winners.append(Lease(d, 'same', 'worker').acquire())
                except ConflictError: pass
            threads = [threading.Thread(target=attempt) for _ in range(12)]
            for t in threads: t.start()
            for t in threads: t.join()
            self.assertEqual(len(winners), 1)
            winners[0].release()

class ClientTests(unittest.TestCase):
    def config(self): return SimpleNamespace(url='https://zentrale.example.com', token='example-sensitive', worker_id='worker-example')
    def test_actions(self):
        calls = []
        def transport(*args): calls.append(args); return 200, b'{}'
        c = Client(self.config(), transport)
        c.claim('job-example'); c.heartbeat('job-example', 'lease-example'); c.complete('job-example', 'lease-example', {'verdict': 'pass'}); c.fail('job-example', 'lease-example', 'password=hidden'); c.resolve('job-example', 'fixed')
        self.assertEqual([json.loads(x[3])['action'] for x in calls], ['claim', 'heartbeat', 'complete', 'fail', 'resolve'])
        self.assertNotIn('hidden', calls[3][3].decode())
    def test_errors(self):
        c = Client(self.config(), lambda *a: (401, b'example-sensitive Bearer another-sensitive lease_token=private'))
        with self.assertRaises(AuthError) as caught: c.claim()
        self.assertNotIn('sensitive', str(caught.exception))
        self.assertNotIn('private', str(caught.exception))
    def test_upload(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'report.json'; p.write_text('{}')
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            def transport(method, url, headers, body):
                self.assertEqual(headers['X-Content-SHA256'], digest)
                self.assertEqual(headers['X-Lease-Token'], 'lease-example')
                return 200, json.dumps({'sha256': digest}).encode()
            self.assertEqual(Client(self.config(), transport).upload_document('job-example', 'lease-example', p)['sha256'], digest)

class BrowserTests(unittest.TestCase):
    def test_allowed(self):
        validate_spec({'steps': [{'action': 'goto', 'url': 'https://site.example.com'}, {'action': 'screenshot'}]})
    def test_reject(self):
        for step in [{'action': x} for x in ['evaluate', 'js', 'script']] + [{'action': 'goto', 'url': 'file:///example'}, {'action': 'goto', 'url': 'javascript:alert(1)'}, {'action': 'click', 'selector': 'button', 'script': 'bad'}]:
            with self.assertRaises(ValueError): validate_spec({'steps': [step]})
        with self.assertRaises(ValueError): validate_spec({'steps': [{'action': 'goto', 'url': 'https://other.example.com'}]}, {'site.example.com'})

class WorkerTests(unittest.TestCase):
    def execute(self, handler, approval=True, heartbeat_error=False, interval=10):
        with tempfile.TemporaryDirectory() as d:
            spec = {'requires_approval': True}
            job = {'id': 'job-example', 'spec': spec, 'spec_hash': spec_hash(spec), 'approved_spec_hash': spec_hash(spec) if approval else None}
            class Fake:
                config = SimpleNamespace(lease_dir=d, worker_id='worker-example')
                calls = []
                def claim(self): return {'job': job, 'lease_token': 'lease-example'}
                def heartbeat(self, *args):
                    if heartbeat_error: raise LeaseLostError('lost')
                def complete(self, *args): self.calls.append(('complete', args))
                def fail(self, *args): self.calls.append(('fail', args))
            client = Fake()
            run_once(client, handler, interval=interval)
            return client.calls
    def test_happy(self): self.assertEqual(self.execute(lambda spec, stop: {'verdict': 'pass'})[0][0], 'complete')
    def test_fail(self):
        def handler(*args): raise RuntimeError('password=hidden')
        calls = self.execute(handler)
        self.assertEqual(calls[0][0], 'fail')
        self.assertNotIn('hidden', str(calls))
    def test_approval(self):
        def handler(*args): self.fail('handler must not run')
        self.assertIn('blocked:', str(self.execute(handler, approval=False)))
    def test_heartbeat_loss(self):
        def handler(spec, stop): self.assertTrue(stop.wait(1)); return {}
        with self.assertRaises(LeaseLostError): self.execute(handler, heartbeat_error=True, interval=0.01)

class SpecHashTests(unittest.TestCase):
    def test_canonical_and_restricted(self):
        self.assertEqual(spec_hash({'b': 2, 'a': 'example'}), spec_hash({'a': 'example', 'b': 2}))
        for value in [1.5, float('nan'), 9007199254740992, {1: 'bad'}]:
            with self.assertRaises(BlockedError): spec_hash({'value': value})

class BrowserVerdictTests(unittest.TestCase):
    def test_console_page_and_step_errors_fail_report(self):
        import sys
        from unittest.mock import patch
        from agent_zentrale.browser_runner import run
        for error_kind in ['console', 'pageerror', 'step']:
            class Page:
                def set_default_timeout(self, value): pass
                def on(self, event, callback):
                    if event == error_kind:
                        callback(SimpleNamespace(type='error'))
                def goto(self, url):
                    if error_kind == 'step': raise RuntimeError('private page detail')
            class Context:
                def route(self, *args): pass
                def new_page(self): return Page()
            class Browser:
                def new_context(self, **kwargs): return Context()
                def close(self): pass
            class Playwright:
                chromium = SimpleNamespace(launch=lambda: Browser())
                def __enter__(self): return self
                def __exit__(self, *args): pass
            fake = SimpleNamespace(sync_playwright=Playwright)
            with tempfile.TemporaryDirectory() as d, patch.dict(sys.modules, {'playwright': SimpleNamespace(), 'playwright.sync_api': fake}):
                report = run({'steps': [{'action': 'goto', 'url': 'https://site.example.com'}]}, d)
                self.assertEqual(report['verdict'], 'fail')
                self.assertEqual(json.loads((Path(d) / 'report.json').read_text())['verdict'], 'fail')
                self.assertNotIn('private page detail', json.dumps(report))

if __name__ == '__main__': unittest.main()
