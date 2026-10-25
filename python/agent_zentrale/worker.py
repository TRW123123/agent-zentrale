"""Handlers must cooperate with cancellation before every external action."""
import hashlib
import json
import threading
from .errors import BlockedError, LeaseLostError, redact
from .lease import Lease

def spec_hash(spec):
    def validate(value):
        if value is None or isinstance(value, (str, bool)): return
        if isinstance(value, int) and abs(value) <= 9007199254740991: return
        if isinstance(value, list):
            for item in value: validate(item)
            return
        if isinstance(value, dict) and all(isinstance(key, str) for key in value):
            for item in value.values(): validate(item)
            return
        raise BlockedError('spec contains unsupported JSON values')
    validate(spec)
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()).hexdigest()

def run_once(client, handler, resource='example-device', interval=10):
    claim = client.claim()
    job = claim.get('job')
    if not job: return False
    jid, token = job['id'], claim['lease_token']
    stopped, cancelled = threading.Event(), threading.Event()
    errors = []
    lease = Lease(client.config.lease_dir, resource, client.config.worker_id, ttl=max(60, interval * 4))
    def heartbeat():
        while not stopped.wait(interval):
            try:
                client.heartbeat(jid, token)
                lease.renew()
            except Exception as exc:
                errors.append(exc)
                cancelled.set()
                return
    thread = None
    try:
        with lease:
            spec = job['spec']
            digest = spec_hash(spec)
            if job.get('spec_hash') != digest: raise BlockedError('spec hash mismatch')
            if spec.get('requires_approval') and job.get('approved_spec_hash') != digest:
                raise BlockedError('human approval required for exact spec')
            thread = threading.Thread(target=heartbeat, daemon=True)
            thread.start()
            try: result = handler(spec, cancelled)
            finally:
                stopped.set()
                thread.join()
            if errors: raise LeaseLostError('heartbeat failed')
            client.complete(jid, token, result)
    except LeaseLostError:
        raise
    except Exception as exc:
        client.fail(jid, token, ('blocked: ' if isinstance(exc, BlockedError) else 'failed: ') + redact(str(exc)))
    finally:
        stopped.set()
        if thread: thread.join()
    return True

def run_loop(client, handler, stop, poll_seconds=5, **kwargs):
    while not stop.is_set():
        run_once(client, handler, **kwargs)
        stop.wait(poll_seconds)
