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
Both use the configured token file as the secret. Expiry and durable reservations
limit replay. Keep reservation files across restarts; deleting them allows replay.
Limit ingress, TLS termination, request size and request time at your proxy.
Only explicitly allowed projects can deliver. Configure target restrictions in
code when different callers should access different devices.

Local leases assume cooperative processes, a trusted user, and a local filesystem
supporting exclusive creation. They do not defend against another process with
write access to that directory. Avoid shared writable directories, symlinks,
network filesystems, and changing the system clock. See docs/leases.md for crash
recovery. Expiry alone cannot stop an old process from touching a device.

Browser allowlists are hostname checks, not an SSRF sandbox: DNS may resolve to
private addresses. Restrict egress outside the process and isolate browsers from
credentials and internal services. Browser clicks and fills may have real effects;
validate the task and obtain approval before using them. The runner itself has
no approval authority. Run it through an approved worker integration.

Error filters cover common credential patterns. They cannot identify every
secret in free text. The browser runner stores generic errors instead of page
messages; screenshots and PDFs still need access controls and retention policies.
