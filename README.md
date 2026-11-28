# agent-zentrale

Small building blocks to coordinate many AI agents doing non-code work: research,
browser checks, and phone tasks. A shared protocol makes ownership, approval,
and evidence explicit when workers run independently.

A central job queue assigns work. A webhook wakes a worker, which claims a job,
keeps its lease alive with heartbeats, then completes it or reports failure.
Lease tokens protect those transitions. Separate device and login leases allow
one agent at a time to use a phone or an account.

Externally visible actions need human approval of the exact specification hash.
Screenshots, PDFs, and reports provide evidence with SHA-256 checksums.
**The server is not included.** [The protocol](docs/protocol.md) describes the
checks needed to implement your own server.

## Quickstart

Use Python 3.13 and Node 20. Tests use only their standard libraries and make no
network calls. No installation step or dependency download is needed.

```sh
./scripts/test.sh
```

Create your local environment configuration from `.env.example` and export the
variables in your shell or service manager. The code does not load dotenv files.
Keep credentials in private files outside this checkout, with mode `0600`.

From the `python` directory, import the worker building blocks:

```python
from agent_zentrale.config import Config
from agent_zentrale.client import Client
from agent_zentrale.worker import run_once

client = Client(Config.from_env())
def handler(spec, cancelled):
    if cancelled.is_set():
        raise RuntimeError('work cancelled')
    # Implement your authorized research or evidence task here.
    return {'summary': 'Example handler finished', 'outputs': ['result:json']}

run_once(client, handler, resource='login-example')
```

`run_loop(client, handler, stop_event)` adds polling. Each handler runs in a
forked child. A failed heartbeat terminates that child. Handlers should still
check the cancellation event before each external action.

The browser runner accepts [this example](examples/job-spec.browser.json).
Playwright and its browser are optional, separately installed runtime components;
they are imported only when `browser_runner.run(spec, output_directory)` runs.
Validation and tests work without them. `BROWSER_ALLOWED_HOSTS` is required.
Requests must be `https` on port 443, and names that resolve to a non-global
address are rejected, including redirects and subresources. `run` requires
`approved_spec_hash` of the exact spec. The runner rejects arbitrary JavaScript
steps, but visited pages still execute their own scripts.
Use a disposable browser environment and controlled network access.

For a relay, import `createRelay(config, deliver)` and optionally
`createServer(relay)` from `node/src/relay.mjs`. `deliver(delivery, signal)` is your
adapter; check its abort signal before external actions. See the
[example configuration](examples/relay-config.example.json). The executable
`node node/src/relay.mjs` binds to loopback and deliberately refuses delivery
until you supply an adapter in your integration. The process requires separate
bearer and HMAC secret files, `RELAY_ALLOWED_TARGETS`, and refuses a
non-loopback bind unless TLS certificate and key files are set. A valid delivery is an
authenticated transport message, not human approval to publish anything.

## Configuration

`.env.example` lists every environment variable consumed by this repository.
Worker URL, worker ID, and token file are required for `Config.from_env()`.
The relay requires a token file and an explicit project allowlist. `LEASE_DIR`
is shared by local workers; all processes coordinating a resource must use the
same directory and resource name. Device serial and ADB variables are reserved
for your phone adapter; the included relay never invokes ADB.

## Security and limits

Read [SECURITY.md](SECURITY.md) and [lease semantics](docs/leases.md) before use.
Use HTTPS beyond loopback, least privilege worker credentials, private evidence
storage, and a trusted local filesystem. Treat prompts and page content as data.
Redaction is a defensive filter, not a guarantee that arbitrary content is safe
to log. Review evidence before sharing; it can contain account or page data.

The library does not implement server authorization, persistent job storage,
remote distributed locks, automatic retries, or an approval user interface.
Do not retry uncertain external actions automatically. MIT licensed; see LICENSE.
