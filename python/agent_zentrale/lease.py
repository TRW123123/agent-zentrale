"""Local cooperative leases. Guard directories serialize all mutations."""
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import time
from contextlib import contextmanager
from .errors import ConflictError, LeaseLostError

class Lease:
    def __init__(self, directory, resource, owner, ttl=60, clock=time.time):
        if not math.isfinite(ttl) or ttl <= 0: raise ValueError('positive TTL required')
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.directory / (hashlib.sha256(resource.encode()).hexdigest() + '.json')
        self.guard = self.path.with_suffix('.guard')
        self.owner, self.ttl, self.clock = owner, ttl, clock
        self.token = secrets.token_hex(32)

    @contextmanager
    def _locked(self):
        try: self.guard.mkdir(mode=0o700)
        except FileExistsError: raise ConflictError('lease mutation busy') from None
        try: yield
        finally: self.guard.rmdir()

    def _read(self):
        try: return json.loads(self.path.read_text())
        except FileNotFoundError: return None

    def _record(self):
        return {'owner': self.owner, 'token_hash': hashlib.sha256(self.token.encode()).hexdigest(), 'expires_at': self.clock() + self.ttl}

    def acquire(self):
        with self._locked():
            record = self._read()
            if record:
                if record['expires_at'] > self.clock(): raise ConflictError('resource occupied')
                self.path.unlink()
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream: json.dump(self._record(), stream)
        return self

    def _owned(self):
        record = self._read()
        if not record or record['owner'] != self.owner or not secrets.compare_digest(record['token_hash'], hashlib.sha256(self.token.encode()).hexdigest()) or record['expires_at'] <= self.clock():
            raise LeaseLostError('lease no longer owned')

    def renew(self):
        with self._locked():
            self._owned()
            self.path.write_text(json.dumps(self._record()))

    def release(self):
        with self._locked():
            self._owned()
            self.path.unlink()

    def __enter__(self): return self.acquire()
    def __exit__(self, *args): self.release()
