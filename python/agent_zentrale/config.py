from dataclasses import dataclass, field
from pathlib import Path
import os
from urllib.parse import urlsplit

@dataclass
class Config:
    url: str
    worker_id: str
    token: str = field(repr=False)
    lease_dir: Path = Path('leases')

    @classmethod
    def from_env(cls):
        url = os.environ['AGENT_ZENTRALE_URL'].rstrip('/')
        parsed = urlsplit(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError('invalid central URL')
        token = Path(os.environ['AGENT_ZENTRALE_TOKEN_FILE']).expanduser().read_text().strip()
        if not token: raise ValueError('empty worker credential')
        return cls(url, os.environ['AGENT_ZENTRALE_WORKER_ID'], token, Path(os.getenv('LEASE_DIR', 'leases')))
