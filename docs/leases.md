# Device and login leases

Use one resource name per phone or login, for example `phone-example` or
`login-example`. Every cooperating Python and Node process must use the same
lease directory and name. Names are SHA-256 hashed into filenames; the record
contains `owner`, `token_hash`, and `expires_at` (Unix seconds).

Directories are created with mode `0700`; records are created exclusively with
`os.open(O_CREAT | O_EXCL, 0600)` or `fs.open(..., 'wx', 0600)`. Existing directory
permissions are not changed: provision them privately before use. A random
256-bit ownership token stays in memory; only its SHA-256 digest reaches disk.
Knowing an owner name does not grant ownership.

Acquisition rejects an unexpired record. An expired record can be replaced.
Renewal and release check owner, token hash, and expiry. Old owners cannot renew
or release a replacement. Python supports a context manager; Node callers use
`try/finally`. Renew well before expiry and stop external actions on lease loss.

A sibling `.guard` directory serializes **all** mutations, including takeover,
renewal and release, across both implementations. Busy guards fail immediately;
callers may retry acquisition with bounded backoff. This prevents a stale reader
from deleting a new owner's record. Corrupt records fail closed. A crash inside
a mutation may leave a guard behind. Each guard contains a private `owner.json`
with PID, hostname, random nonce, and creation time. Guards recover automatically
when the local owner PID is dead. A live local PID is never treated as stale
because of age. A foreign host, or a guard with a missing or unreadable owner
file, is stale after the configured timeout (default 10 seconds); missing owner
files use the directory modification time. Configure the timeout with
`LEASE_GUARD_STALE_SECONDS`, Python's `guard_stale_seconds` constructor argument,
or Node's sixth `guardStaleSeconds` argument. Recovery atomically renames the
stale guard before removing it; cleanup checks the owner's nonce. Fresh live
guards remain busy, including when their creation time is already older than
the timeout. The timeout still applies to a foreign host and to a guard whose
owner file is missing.
Guards are cooperative and best-effort; the critical section is very short, so keep `LEASE_GUARD_STALE_SECONDS` well above it.

These leases are cooperative local coordination, not distributed fencing.
Clocks must agree and stalled processes must check cancellation before actions.
An in-flight operation may finish after lease loss. Use server fencing tokens or
device-side enforcement where overlap must be impossible. A single worker may
acquire multiple distinct resources in a fixed order if it needs phone and login
ownership together.

The optional Node queue orders tickets by timestamp, with a random tie breaker.
Tickets expire at the caller's deadline and are removed on success, timeout or
cancellation. Queue fairness applies to queue users; direct lease acquisition can
bypass it. Keep the directory on one host with a stable clock.
