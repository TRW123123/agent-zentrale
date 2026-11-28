"""Local cooperative leases. Guard directories serialize all mutations."""
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import socket
import time
from contextlib import contextmanager
from .errors import ConflictError, LeaseLostError

def assert_private_dir(directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.stat().st_mode & 0o077:
        raise PermissionError('directory must not be group or world accessible')
    return directory

class Lease:
    def __init__(self, directory, resource, owner, ttl=60, clock=time.time, guard_stale_seconds=None):
        if not math.isfinite(ttl) or ttl <= 0: raise ValueError('positive TTL required')
        if guard_stale_seconds is None:
            guard_stale_seconds = float(os.environ.get('LEASE_GUARD_STALE_SECONDS', '10'))
        if not math.isfinite(guard_stale_seconds) or guard_stale_seconds <= 0:
            raise ValueError('positive guard stale timeout required')
        self.guard_stale_seconds = guard_stale_seconds
        self.directory = assert_private_dir(directory)
        self.path = self.directory / (hashlib.sha256(resource.encode()).hexdigest() + '.json')
        self.guard = self.path.with_suffix('.guard')
        self.owner, self.ttl, self.clock = owner, ttl, clock
        self.token = secrets.token_hex(32)

    def _guard_owner(self, guard=None):
        try: return json.loads(((self.guard if guard is None else guard) / 'owner.json').read_text())
        except (OSError, ValueError): return None

    def _guard_identity(self, guard):
        try: stat = guard.stat()
        except FileNotFoundError: return None
        owner = self._guard_owner(guard)
        return stat.st_dev, stat.st_ino, owner.get('nonce') if isinstance(owner, dict) else None

    def _guard_stale(self):
        owner = self._guard_owner()
        if isinstance(owner, dict):
            pid = owner.get('pid')
            if owner.get('hostname') == socket.gethostname() and type(pid) is int and pid > 0:
                try: os.kill(pid, 0)
                except ProcessLookupError: return True
                except PermissionError: return False
                else: return False
            created = owner.get('created_at')
            if isinstance(created, (int, float)) and not isinstance(created, bool) and self.clock() - created > self.guard_stale_seconds:
                return True
            if isinstance(created, (int, float)) and not isinstance(created, bool):
                return False
        try: return self.clock() - self.guard.stat().st_mtime > self.guard_stale_seconds
        except FileNotFoundError: return False

    @contextmanager
    def _locked(self):
        nonce = secrets.token_hex(16)
        try: self.guard.mkdir(mode=0o700)
        except FileExistsError:
            identity = self._guard_identity(self.guard)
            if identity is None or not self._guard_stale(): raise ConflictError('lease mutation busy') from None
            stale = self.guard.with_name(self.guard.name + '.stale-' + secrets.token_hex(16))
            try: self.guard.rename(stale)
            except FileNotFoundError: raise ConflictError('lease mutation busy') from None
            if self._guard_identity(stale) != identity:
                try:
                    if not os.path.lexists(self.guard): os.rename(stale, self.guard)
                except OSError: pass
                raise ConflictError('lease mutation busy')
            shutil.rmtree(stale)
            try: self.guard.mkdir(mode=0o700)
            except FileExistsError: raise ConflictError('lease mutation busy') from None
        try:
            fd = os.open(self.guard / 'owner.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                json.dump({'pid': os.getpid(), 'hostname': socket.gethostname(),
                           'nonce': nonce, 'created_at': self.clock()}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            yield
        finally:
            owner = self._guard_owner()
            if isinstance(owner, dict) and owner.get('nonce') == nonce:
                (self.guard / 'owner.json').unlink()
                self.guard.rmdir()

    def _quarantine(self):
        if self.path.exists():
            os.replace(self.path, self.path.with_name(self.path.name + '.corrupt-' + secrets.token_hex(4)))

    def _read(self):
        try: text = self.path.read_text()
        except FileNotFoundError: return None
        try: data = json.loads(text)
        except ValueError:
            self._quarantine()
            raise LeaseLostError('corrupt lease record') from None
        if not isinstance(data, dict):
            self._quarantine()
            raise LeaseLostError('corrupt lease record')
        return data

    def _atomic_write(self, path, text):
        tmp = path.with_name(path.name + '.tmp-' + secrets.token_hex(8))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            try: os.unlink(tmp)
            except OSError: pass
            raise
        os.replace(tmp, path)
        dirfd = os.open(path.parent, os.O_RDONLY)
        try: os.fsync(dirfd)
        finally: os.close(dirfd)

    def _record(self):
        return {'owner': self.owner, 'token_hash': hashlib.sha256(self.token.encode()).hexdigest(), 'expires_at': self.clock() + self.ttl}

    def acquire(self):
        with self._locked():
            record = self._read()
            if record:
                if record.get('expires_at', 0) > self.clock(): raise ConflictError('resource occupied')
                self.path.unlink()
            self._atomic_write(self.path, json.dumps(self._record()))
        return self

    def _owned(self):
        record = self._read()
        digest = hashlib.sha256(self.token.encode()).hexdigest()
        token_hash = record.get('token_hash') if isinstance(record, dict) else None
        expires = record.get('expires_at') if isinstance(record, dict) else None
        if (not record or record.get('owner') != self.owner or not isinstance(token_hash, str) or len(token_hash) != len(digest)
                or not secrets.compare_digest(token_hash, digest) or isinstance(expires, bool) or not isinstance(expires, (int, float))
                or expires <= self.clock()):
            raise LeaseLostError('lease no longer owned')

    def renew(self):
        with self._locked():
            self._owned()
            self._atomic_write(self.path, json.dumps(self._record()))

    def release(self):
        with self._locked():
            self._owned()
            self.path.unlink()

    def __enter__(self): return self.acquire()
    def __exit__(self, *args): self.release()
