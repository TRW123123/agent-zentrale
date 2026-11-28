"""Handlers run in a forked child. A failed heartbeat terminates that child."""
import hashlib
import json
import multiprocessing
import queue
import threading
from .errors import BlockedError, LeaseLostError, redact
from .lease import Lease

def spec_hash(spec):
    def validate(value):
        if value is None or isinstance(value, (str, bool)): return
        if isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 9007199254740991: return
        if isinstance(value, list):
            for item in value: validate(item)
            return
        if isinstance(value, dict) and all(isinstance(key, str) for key in value):
            for item in value.values(): validate(item)
            return
        raise BlockedError('spec contains unsupported JSON values')
    validate(spec)
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()).hexdigest()

def _isolated_handler(handler, spec, cancelled, result_queue):
    try:
        result_queue.put(('ok', handler(spec, cancelled)))
    except BlockedError as exc:
        result_queue.put(('blocked', redact(str(exc))))
    except Exception as exc:
        result_queue.put(('error', redact(str(exc))))
    result_queue.close()
    result_queue.join_thread()

def _collect_result(proc, result_queue):
    deadline_spins = 50
    while deadline_spins:
        try:
            return result_queue.get_nowait()
        except queue.Empty:
            if proc.exitcode is not None:
                deadline_spins -= 1
            threading.Event().wait(0.01)
    raise RuntimeError('handler exited without result')

def run_once(client, handler, resource='example-device', interval=10):
    claim = client.claim()
    job = claim.get('job')
    if not job: return False
    jid, token = job['id'], claim['lease_token']
    ctx = multiprocessing.get_context('fork')
    stopped, cancelled = threading.Event(), ctx.Event()
    errors = []
    proc = None
    lease = Lease(client.config.lease_dir, resource, client.config.worker_id, ttl=max(60, interval * 4))
    def heartbeat():
        while not stopped.wait(interval):
            try:
                client.heartbeat(jid, token)
                lease.renew()
            except Exception as exc:
                errors.append(exc)
                cancelled.set()
                if proc is not None and proc.is_alive():
                    proc.terminate()
                return
    thread = None
    try:
        with lease:
            spec = job['spec']
            digest = spec_hash(spec)
            if job.get('spec_hash') != digest:
                raise BlockedError('spec hash mismatch')
            if not isinstance(spec, dict) or not isinstance(spec.get('requires_approval'), bool):
                raise BlockedError('requires_approval must be explicit')
            if spec['requires_approval'] and job.get('approved_spec_hash') != digest:
                raise BlockedError('human approval required for exact spec')
            result_queue = ctx.Queue()
            proc = ctx.Process(target=_isolated_handler, args=(handler, spec, cancelled, result_queue))
            proc.start()
            thread = threading.Thread(target=heartbeat, daemon=True)
            thread.start()
            proc.join(max(30, interval + 15))
            if proc.is_alive():
                cancelled.set()
                proc.terminate()
                proc.join(2)
                raise LeaseLostError('handler timed out')
            if errors:
                raise LeaseLostError('heartbeat failed')
            kind, payload = _collect_result(proc, result_queue)
            if kind == 'blocked':
                raise BlockedError(payload)
            if kind != 'ok':
                raise RuntimeError(payload)
            client.complete(jid, token, payload)
    except LeaseLostError:
        raise
    except Exception as exc:
        client.fail(jid, token, ('blocked: ' if isinstance(exc, BlockedError) else 'failed: ') + redact(str(exc)))
    finally:
        stopped.set()
        if proc is not None and proc.is_alive():
            proc.terminate()
            proc.join(2)
        if thread:
            thread.join()
    return True

def run_loop(client, handler, stop, poll_seconds=5, **kwargs):
    while not stop.is_set():
        run_once(client, handler, **kwargs)
        stop.wait(poll_seconds)
