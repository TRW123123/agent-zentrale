# Security

Report vulnerabilities by opening a private security advisory on the repository.
Do not put credentials, prompts, or evidence in public issues.

## Threat model

Workers trust the central server to authenticate callers, atomically claim jobs,
enforce retry limits, check approval hashes, and authorize documents. Webhooks
are notifications and must never bypass claim or approval. Use independent,
least privilege credentials for workers. Do not forward authorization across
redirects; the Python client refuses redirects.

The relay authenticates either a Bearer credential with a constant time
comparison or a hexadecimal HMAC-SHA256 signature over the exact raw body.
Bearer and HMAC use different secret files. Both files must be mode 0600 and
hold a single line of at least 32 characters. Project and target allowlists are
required. `expires_at` must fall within five minutes. Plain HTTP binds only on
loopback; any other host requires TLS certificate and key files. Responses send
`nosniff` and `no-store`. Keep reservation files across restarts; deleting them
allows replay until the capped expiry. Limit ingress and request rate at your proxy.

Local leases assume cooperative processes, a trusted user, and a local filesystem
supporting exclusive creation. They do not defend against another process with
write access to that directory. Avoid shared writable directories, symlinks,
network filesystems, and changing the system clock. See docs/leases.md for crash
recovery. Expiry alone cannot stop an old process from touching a device.

Browser navigation requires a non-empty host allowlist, `https`, and port 443.
Each allowed name is resolved, and any address that is not global is rejected,
including private, loopback, link-local, and metadata ranges. `run` also
requires the approval hash of that exact spec. A name can still change address
after the check, so keep egress tight and isolate the browser from credentials.
Clicks and fills have real effects.

Error filters cover common credential patterns. They cannot identify every
secret in free text. The browser runner stores generic errors instead of page
messages; screenshots and PDFs still need access controls and retention policies.
