# Job protocol, version 1

This is a server implementation contract. No server is supplied. JSON is UTF-8.
Use HTTPS and `Authorization: Bearer <worker-credential>`. Never trust a worker
ID from the body without checking it against the authenticated principal.

## State and ownership

`queued -> claimed -> done` is the successful lifecycle. Each claim increments
`attempts` and issues a fresh, cryptographically random `lease_token` with an
expiry. Claims must be transactional: only one worker may win. No eligible job
returns `{"job":null}`. Heartbeats extend the active lease; expired claims are
fenced immediately. Never reuse a lease token after expiry or requeue.

A failure may move to `failed` (permanent), `blocked` (human intervention), or
`needs_review` (uncertain outcome). Expired work moves to `needs_review` unless
the server can establish it is safe to retry. An authorized `resolve` operation
can requeue reviewed work; it is not an unconditional retry. `done` is terminal.

The server sets `attempts` and `max_attempts`, rejects claims at the limit, and
rejects requeue at the limit. `resolve` never resets attempts. Raising the limit
requires a separately authorized human decision. Retry only known safe operations;
an uncertain send or publication needs review even when attempts remain.

`dedup_key` belongs to job submission (`POST /api/jobs` in a server integration).
Enforce uniqueness within the submitting principal/project scope. Identical
retries return the existing job; the same key with a different spec is a conflict.

## Approval

The spec contains `requires_approval: true` for externally visible actions.
`spec_hash` is SHA-256 over UTF-8 JSON serialized with sorted keys, no whitespace,
no ASCII escaping, and no NaN or Infinity. This small protocol restricts specs to
JSON objects/arrays, strings, booleans, null and safe integers; no floating-point
values. This avoids number formatting differences across runtimes. Producers must
normalize their specs consistently before hashing.

A human approval operation, separate from worker credentials, records
`approved_spec_hash`. The server issues a claim only if it matches the current
`spec_hash`. Changing any field invalidates approval. The worker recomputes the
hash and checks both hashes before invoking its handler. Neither a prompt nor a
webhook may approve work. Server and handler must check current approval again
before an external action if specifications or approvals can change while running.

## Actions

`POST /api/actions` accepts `{"action":"<name>","args":{...}}`.
The examples use placeholder identifiers and tokens; tokens must never be logged.

Claim request:

```json
{"action":"claim","args":{"worker":"worker-example","job_id":"job-example"}}
```

Claim response (hash values below stand for the actual 64 hexadecimal digits):

```json
{"job":{"id":"job-example","state":"claimed","attempts":1,"max_attempts":3,"spec":{"requires_approval":true,"task":"Check example screen"},"spec_hash":"<spec-sha256>","approved_spec_hash":"<spec-sha256>"},"lease_token":"<opaque-lease-token>","lease_expires_at":"2030-01-01T00:01:00Z"}
```

Subsequent requests:

```json
{"action":"heartbeat","args":{"job_id":"job-example","lease_token":"<opaque-lease-token>"}}
```

```json
{"action":"complete","args":{"job_id":"job-example","lease_token":"<opaque-lease-token>","result":{"summary":"Check finished","verdict":"pass","outputs":["result:json","document:document-example"]}}}
```

```json
{"action":"fail","args":{"job_id":"job-example","lease_token":"<opaque-lease-token>","reason":"blocked: human login required"}}
```

```json
{"action":"resolve","args":{"job_id":"job-example","disposition":"requeue","note":"Human confirmed login restored"}}
```

Responses use `{"ok":true,"state":"done"}` or the resulting state; heartbeat
also returns `lease_expires_at`. Resolve requires review authority or narrowly
scoped permission to resolve the worker's own blocked jobs after the blocker is
fixed. It does not use an expired lease token. Complete, fail, heartbeat and
uploads require worker identity, active lease token and job ownership. Store
only token hashes server-side and compare safely. Completion and failure consume
the lease. For ambiguous responses, inspect job state rather than repeating work.

## Evidence

Upload raw bytes to `POST /api/documents?job_id=job-example` with worker auth,
`X-Lease-Token`, URL-encoded `X-File-Name`, `Content-Type`, and
`X-Content-SHA256`. The server computes and verifies the digest, enforces size
limits, sanitizes the filename, and returns:

```json
{"id":"document-example","name":"artifact-1.png","size":1234,"sha256":"<content-sha256>"}
```

Authorize document listing and downloads independently. Do not expose public
buckets by default. Set a documented retention period and remove expired objects.
The client verifies the returned digest. A browser `report.json` contains
`verdict`, ordered `steps` with `ok`, generic `errors`, and `artifacts` containing
`name`, `size`, and `sha256`. Any step, console, or page error makes its verdict
`fail`. An unsuccessful check may still be a successfully completed job whose
result contains `verdict: fail`. Upload the report as a separate document with
its own digest; a report cannot include its own checksum.

## Wake-up and relay delivery

Wake-up payload:

```json
{"event":"job_ready","event_id":"event-example","job_id":"job-example","worker":"worker-example","expires_at":"2030-01-01T00:00:00Z"}
```

Recommend `X-Signature-SHA256`: lowercase hexadecimal HMAC-SHA256 of the exact raw
request bytes using a separately provisioned secret. Verify it before parsing,
check expiry, deduplicate event IDs, then claim from the server. A wake-up grants
no job ownership. For the included relay, that header is checked with
`RELAY_HMAC_SECRET_FILE`, which must differ from `RELAY_AUTH_TOKEN_FILE`. Bearer
auth remains available. `expires_at` must be within five minutes, and
`RELAY_ALLOWED_TARGETS` is required.
Relay delivery has this separate shape:

```json
{"event_id":"event-example","project":"demo-project","prompt":"Check the example screen.","prompt_sha256":"<prompt-utf8-sha256>","expires_at":"2030-01-01T00:00:00Z","target":"phone-example"}
```

The relay validates all fields, hash, expiry, auth and project allowlist before
atomically reserving the event ID. Concurrent repetitions return `duplicate`;
that response means reserved previously, not necessarily delivered. Event IDs
must be globally unique across trusted senders. Only status and hashes are
persisted. Failed or interrupted deliveries remain reserved for review. It
cannot guarantee exactly-once external effects across crashes. Reserve before
calling the adapter; never automatically release a reservation after uncertainty.
The adapter must acquire an approved central job before externally visible work.

## Errors

HTTP errors: `401/403` -> AuthError; `409` -> ConflictError; `410` ->
LeaseLostError; `408/425/429/5xx` -> RetryableError; other failures ->
PermanentError. `BlockedError` means human intervention. All inherit ZentraleError.
An error response should contain a generic code and message, never credentials.
Retryable describes transport/service conditions, not permission to repeat an
external action. Lease loss stops work; conflicts require inspecting ownership.
