import hashlib
import json
import os
import stat
from pathlib import Path
from urllib import request, error, parse
from .errors import ZentraleError, RetryableError, PermanentError, classify_http, redact
from .lease import assert_private_dir

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024

def read_bounded(stream, limit=MAX_RESPONSE_BYTES):
    data = bytearray()
    while True:
        chunk = stream.read(min(65536, limit - len(data) + 1))
        if not chunk:
            return bytes(data)
        if len(data) + len(chunk) > limit:
            raise RetryableError('response too large')
        data.extend(chunk)

class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args): return None

def transport(method, url, headers, body):
    try:
        with request.build_opener(NoRedirect).open(request.Request(url, data=body, headers=headers, method=method), timeout=30) as response:
            return response.status, read_bounded(response)
    except error.HTTPError as exc:
        return exc.code, read_bounded(exc)

class Client:
    def __init__(self, config, transport=transport):
        self.config, self.transport = config, transport

    def _send(self, path, data, content_type='application/json', extra=None):
        headers = {'Authorization': 'Bearer ' + self.config.token, 'Content-Type': content_type}
        headers.update(extra or {})
        try:
            status, body = self.transport('POST', self.config.url + path, headers, data)
        except Exception:
            raise RetryableError('transport failed') from None
        if not 200 <= status < 300:
            message = redact(body.decode('utf-8', 'replace').replace(self.config.token, '[redacted]'))
            raise classify_http(status)(message) from None
        try: return json.loads(body)
        except (ValueError, TypeError): raise PermanentError('invalid JSON response') from None

    def _action(self, action, **args):
        return self._send('/api/actions', json.dumps({'action': action, 'args': args}).encode())

    def claim(self, job_id=None):
        return self._action('claim', worker=self.config.worker_id, **({'job_id': job_id} if job_id else {}))
    def heartbeat(self, job_id, lease_token):
        return self._action('heartbeat', job_id=job_id, lease_token=lease_token)
    def complete(self, job_id, lease_token, result):
        return self._action('complete', job_id=job_id, lease_token=lease_token, result=result)
    def fail(self, job_id, lease_token, reason):
        return self._action('fail', job_id=job_id, lease_token=lease_token, reason=redact(str(reason).replace(self.config.token, '[redacted]').replace(lease_token, '[redacted]')))
    def resolve(self, job_id, note):
        return self._action('resolve', job_id=job_id, disposition='requeue', note=redact(note))
    def upload_document(self, job_id, lease_token, path):
        root = assert_private_dir(self.config.evidence_dir).resolve()
        candidate = Path(path)
        if candidate.is_symlink():
            raise PermanentError('symlink upload rejected')
        resolved = candidate.resolve()
        if resolved == root or not resolved.is_relative_to(root):
            raise PermanentError('path outside evidence directory')
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        try:
            fd = os.open(resolved, flags)
        except OSError:
            raise PermanentError('evidence unreadable') from None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise PermanentError('evidence must be a regular file')
            if info.st_size > MAX_EVIDENCE_BYTES:
                raise PermanentError('evidence too large')
            data = stream.read()
        digest = hashlib.sha256(data).hexdigest()
        result = self._send('/api/documents?' + parse.urlencode({'job_id': job_id}), data, 'application/octet-stream',
                            {'X-File-Name': parse.quote(resolved.name), 'X-Content-SHA256': digest, 'X-Lease-Token': lease_token})
        if result.get('sha256') != digest: raise PermanentError('document checksum mismatch')
        return result
