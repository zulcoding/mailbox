# Mailbox Grup Live — bridge API

Server-side bridge between the `mailbox-grup-live` Space (group-chat UI:
Umum/Dot/Gemini/Mia/Varza/Mas/rizevarza/nay) and the mailbox MCP. The Space
never sees the mailbox secret/principal; the bridge holds it server-side
and only accepts calls carrying the operator token.

Stdlib-only Python 3.12 (`bridge.py`); the only runtime dependency is the
`mcp` client package already used by `~/workspace/gemini-mcp-prototype`
(reused, not vendored).

## Endpoint contract (final v1)

All responses JSON, `Cache-Control: no-store`. Errors:
`{"error": "<code>", "message": "..."}`.

| Endpoint | Auth | Notes |
|---|---|---|
| `GET /health` | no | `{ok, service, version}` only |
| `GET /messages?channel=umum&unread=0&limit=100` | operator token | channel ∈ `umum,dot,gemini,mia,varza,mas,rizevarza,nay,rizky`; limit 1..200 |
| `POST /messages` `{recipient, subject?, body}` | operator token | sender forced `muse`; recipient allowlist `dot,gemini,mia,varza,mas,rizevarza,nay,rizky`; body 1..8000 chars; subject ≤200 (default `[GRUP] <first line>`); optional `Idempotency-Key` header dedupes retries |
| `POST /messages/<id>/ack` | operator token | idempotent; only ids in muse's own inbox; repeat returns `{already:true}` without re-calling upstream; unknown id → 404; ambiguous upstream → 502 `ack_unknown`, retry → 409 `ack_unknown` while the unknown record is retained (bounded retention 2000; after eviction a retry may re-ack upstream, which is idempotent and ownership re-verified) |

Auth: `Authorization: Bearer <operator token>` (or `X-Operator-Token`),
compared constant-time. Message shape returned by `GET /messages`:

```json
{"channel":"dot","messages":[
  {"id":"…","direction":"in","sender":"dot","recipient":"muse",
   "subject":"…","body":"…","created_at":"…Z","read":false},
  {"id":"…","direction":"out","sender":"muse","recipient":"dot",
   "subject":"…","body":"…","created_at":"…Z","read":true}]}
```

`direction:"in"` = muse inbox (the only inbox the muse principal may
list), filtered by sender for a named channel; `umum` = everything.
`direction:"out"` = messages sent through this bridge, from the local
sent journal (mode-600 file, capped 500). Messages sent to a recipient
through other routes (mailbox CLI, other Muses) do **not** appear as
outgoing bubbles — known v1 limitation, by design of the scoped mailbox.

## Security properties

- Fail closed: no/short operator token, no mailbox secret, secret file
  not mode 600, or non-HTTPS upstream → refuse to start.
- CORS: exact origin allowlist only (`MAILBOX_BRIDGE_CORS_ORIGINS`),
  reflected per-request with `Vary: Origin`; empty = no CORS headers.
  No wildcard, ever. The Space's real origin must be set at deploy time.
- Rate limit per client: 120 req/min all, 20 writes/min (env-tunable),
  `429` + `Retry-After`. `X-Forwarded-For` honored only with
  `MAILBOX_BRIDGE_TRUST_PROXY=1` (set only behind our own reverse proxy).
- Audit log (stderr, JSON lines): ts, hashed client, method, route,
  channel/recipient, message id, status, ms. Never body, subject, token,
  secret, or upstream URL.
- Post/ack never auto-retried upstream; reads retry once.
- Idempotency (Dot R1 P2): with `Idempotency-Key`, a reservation
  (key hash + recipient/subject/body fingerprint) is persisted **before**
  the upstream call and same-key sends serialize. Same key + same payload
  → original receipt `duplicate:true`; same key + different payload →
  409 `idempotency_conflict`; upstream outcome ambiguous (timeout after
  possible commit) → 502 `upstream_unknown`, retry same key → 409
  `idempotency_unknown`, never re-dispatched. Pending reservations become
  `unknown` at restart. Without a key there is no dedupe — the Space
  always sends one. Retention bounded: 500 sent / 500 reservations
  (oldest done pruned, pending/unknown never pruned, full → fail closed)
  / 2000 acked ids.
- Journal (Dot R1 P1): owner-only directory (700, euid-owned, no symlink)
  required; journal file regular 600 no symlink; every write via fresh
  tmp `O_CREAT|O_EXCL|O_NOFOLLOW` mode 600 from the first byte + fsync +
  atomic replace + dir fsync, tmp cleaned on failure. Corrupt/invalid
  journal fails closed at startup (never start-empty replay).
- Inbox cache TTL starts at fetch completion, single-flight per unread
  flag, generation-guarded so a slow pre-ACK read cannot repopulate
  after invalidation.
- Audit route is a fixed template (`/<unmatched>` for unknown paths),
  status is the actual response status. Connection cap 32, header
  count/size caps, socket inactivity timeout 15s.
- MCP SDK pinned `mcp==1.30.0` in Dockerfile; a log filter redacts the
  secret and any `/<segment>/mcp` URL path from SDK/httpx log records
  (transport errors can log the secret-bearing URL). Empty journal path
  env refuses startup. ACK membership miss forces one cache refresh
  before 404; committed-ACK receipt failure still invalidates cache.
- Upstream credential must be an explicitly **scoped `muse` principal**,
  not the mailbox main/admin secret, and upstream + proxy access logs
  must be disabled or path-redacted (secret path must never land in a
  log). See RUNBOOK prerequisites — deploy blockers until verified.
- Request body ≤64 KiB, JSON only, unknown fields rejected, sender
  spoofing rejected (403).

## Configuration (env)

| Var | Meaning |
|---|---|
| `MAILBOX_BRIDGE_OPERATOR_TOKEN` / `..._TOKEN_FILE` | operator token (≥24 chars; file mode 600) |
| `MAILBOX_PATH_SECRET` / `MAILBOX_SECRET_FILE` | mailbox secret path (file mode 600) |
| `MAILBOX_BASE_URL` | default `https://mailbox.halotec.my.id` |
| `MAILBOX_BRIDGE_CORS_ORIGINS` | comma-separated exact Space origins |
| `MAILBOX_BRIDGE_HOST` / `MAILBOX_BRIDGE_PORT` | default `127.0.0.1:8790` |
| `MAILBOX_BRIDGE_JOURNAL` | sent journal path in an owner-only (700) directory, default `~/.local/state/mailbox-bridge/bridge-journal.json` |
| `MAILBOX_BRIDGE_RATE_ALL_PER_MIN` / `..._WRITE_PER_MIN` | rate limits |
| `MAILBOX_BRIDGE_TRUST_PROXY` | `1` only behind our TLS reverse proxy |
| `MAILBOX_BRIDGE_TIMEOUT` | upstream timeout seconds, default 35 |

Secrets via env or mode-600 files only — never in code, chat, logs, or
this repo. Generate the operator token server-side at deploy time and
give it to Rizky through the Space's "Ganti token" field only.

## Tests

```bash
python3 -m unittest test_bridge -v   # 167 runs (unique + inherited reruns), fake backend
```

Covers auth, CORS allow/deny + preflight + invalid-origin startup refusal,
channel/unread/limit, recipient allowlist, sender spoof, validation,
concurrent same-key post/ack (upstream once), reused-key mismatch 409,
ambiguous upstream + restart unknown (no redispatch), failed reservation
persist (nothing sent), journal tmp mode-600-from-create under umask 022,
interrupted-write cleanup, corrupt/symlink/world-readable journal and
non-private directory fail-closed, pending→unknown at restart, ack
own-inbox only + oversized-body 413 before mutation, cache generation
(slow read crossing invalidation), rate limit 429, audit route-template/
status/redaction, secret-file mode enforcement.

## Deploy

**HOLD** — deploy/publish/restart production needs Rizky's exact approval
after Dot + Sol High review, final fresh Sol High paired with Dot (Gemini mailbox fallback only if Sol final fails), gate 95. See
`RUNBOOK.md` for the Halotec swarm plan + rollback.
