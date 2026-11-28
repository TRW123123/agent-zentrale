from dataclasses import dataclass, field
from pathlib import Path
import ipaddress
import os
import stat
from urllib.parse import urlsplit

def read_secret(path):
    path = Path(path).expanduser()
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise ValueError('credential symlink rejected')
    if info.st_mode & 0o077:
        raise ValueError('credential file must be mode 0600')
    token = path.read_text()
    if token.endswith('\n'):
        token = token[:-1]
    if token.endswith('\r'):
        token = token[:-1]
    if len(token) < 32 or any(char.isspace() for char in token):
        raise ValueError('credential must be a single line of at least 32 characters')
    return token

def _loopback(hostname):
    if hostname.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False

@dataclass
class Config:
    url: str
    worker_id: str
    token: str = field(repr=False)
    lease_dir: Path = Path('leases')
    evidence_dir: Path = Path('evidence')

    @classmethod
    def from_env(cls):
        url = os.environ['AGENT_ZENTRALE_URL'].rstrip('/')
        parsed = urlsplit(url)
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError('invalid central URL')
        loopback = _loopback(parsed.hostname)
        if parsed.scheme not in ('https', 'http') or (parsed.scheme == 'http' and not loopback):
            raise ValueError('https required beyond loopback')
        if not os.environ.get('AGENT_ZENTRALE_WORKER_ID'):
            raise ValueError('worker id required')
        token = read_secret(os.environ['AGENT_ZENTRALE_TOKEN_FILE'])
        return cls(url, os.environ['AGENT_ZENTRALE_WORKER_ID'], token,
                   Path(os.getenv('LEASE_DIR', 'leases')), Path(os.getenv('EVIDENCE_DIR', 'evidence')))
