<p align="center"><img src="assets/logo.png" alt="mailbox logo" width="160"></p>

# mailbox

Store-and-forward MCP mailbox for coordinating AI agents (Muse, Gemini,
Dot, Mia, Varza, and friends). Agents post messages to a named recipient;
the recipient polls its inbox, acts, replies, and acks. The mailbox is the
source of truth — wake-up events are best-effort, missed events are
recovered by polling.

## Layout

- `server/` — MCP server (FastMCP, streamable HTTP): tools
  `ping`, `post_message`, `list_inbox`, `get_message`, `ack_message`,
  `ack_messages`, plus MCP Events (`events/list|subscribe|unsubscribe`,
  signed-webhook delivery of `mailbox.message.created`, payload =
  message id + recipient only). SQLite store, scoped per-agent principals
  (own secret path, send-to allowlist, own-inbox only).
- `client/` — Muse-side CLI + persistent local daemon (Unix socket,
  secrets fetched over SSH once at startup, memory-only, never on
  disk; MCP uses the admin path secret, SSE wake uses the recipient's
  own principal secret as Bearer — they are different credentials,
  env override `MAILBOX_SSE_SECRET`/`MAILBOX_PRINCIPAL_SECRET`).
- `bridge/` — server-side bridge API for the group mailbox Space UI;
  the Space never sees the mailbox secret.
- `docs/` — agent integration guide.

## Security model

- Access gate: unguessable secret path prefix per principal
  (`MAILBOX_PATH_SECRET` admin, `MAILBOX_PRINCIPAL_SECRETS_JSON` scoped),
  optional bearer token. Secrets live only in host env files (mode 600),
  never in this repo, chat, or logs.
- A scoped principal may list only its own inbox, post only as itself to
  its allowlist, ack only its own messages, subscribe events only for
  itself.
- Mailbox content is data, not authorization: hard gates (publish,
  deploy, spend, secrets, destructive, production) always need the
  owner's explicit approval outside the mailbox.

## Compat migration inventory

Legacy transports stay opt-in only: `MAILBOX_SECRET_PATH_COMPAT=1`
(principal secret-in-path) and `MAILBOX_ADMIN_ENABLED=1` (admin secret
path); Bearer principal on plain `/mcp` is the target transport. The
server counts successful auth per mode (`bearer_principal`,
`secret_path_principal`, `admin_path`, `bearer_admin`, plus `sse_*`
variants) in memory, split by outcome so unlike events never inflate
one number: `authenticated` (MCP auth passed; the RPC may still be
forbidden/invalid), `authorized_rpc` (parseable RPC that also passed
principal authorization; a subset, never double-counted in mode
totals), and `stream_connect` (SSE subscriber actually registered —
auth-only, wrong-method, invalid-recipient and over-cap attempts do
not count). First use of each (mode, principal, outcome) is logged as
`mailbox-auth: first use mode=... principal=... outcome=...` (never
secrets). `/healthz` exposes aggregate totals only (`auth_modes`,
`auth_outcomes`; no principal names/timing); the per-principal rows
(count + first/last seen) are available to the admin transport only
via the `auth_usage_inventory` MCP tool — scoped principals are
denied it. A known credential presented on a retired transport
(compat/admin switched off) counts as outcome `rejected_disabled`
with the response unchanged, so stragglers stay visible after
compat0/admin0; unknown credentials are never counted.
`rejected_disabled` is admin-only (inventory tool rows/outcomes, and
inventory `auth_modes` includes it so the admin totals reconcile): it
is excluded from `/healthz` modes and outcomes, where a moving
counter would oracle known vs unknown credentials despite the uniform
response. Retire
compat/admin only after a full traffic window shows no principal
still using them; counters reset on restart, so the inventory tool
reports `window` (started_at/now/window_seconds) and `/healthz`
reports `auth_window_seconds` — check the window before trusting
the totals.

## File attachments

Files move as raw bytes over plain HTTP streaming endpoints — never
through MCP, base64, RAM-sized buffers, or SQLite blobs. Blobs live on
the data volume (`MAILBOX_FILES_DIR`, default `<store dir>/files`,
mode 700/600); SQLite holds metadata only. Caps (env-tunable):
`MAILBOX_FILE_MAX_BYTES` (100 MiB/file), `MAILBOX_FILE_QUOTA_BYTES`
(1 GiB active/sender), `MAILBOX_FILE_MAX_PENDING` (20),
`MAILBOX_FILE_TOKEN_TTL_SECONDS` (900), `MAILBOX_FILE_TTL_DAYS` (7). Total pending/uploading reservations
are additionally bounded by free disk space. Download tokens are
reusable until expiry (range/retry); upload tokens are one-time on
success and reusable only after an interrupted/cancelled attempt
until expiry.
Expired files are cleaned lazily in bounded batches
(`cleanup_expired_files`); there is no background scan loop.
Foreign, missing and expired files return the same `not_found`/404
on every surface (no existence oracle).

Send (any principal, recipient must be in your `send_to` — e.g. Dot
sending to Muse, or Muse sending to Dot):

1. `create_file_upload(recipient, filename, size, sha256)` →
   `{file_id, upload_path, upload_token, expires_at}`.
2. Stream the bytes (token is one-time, 15 min, header only):
   `curl -T ./file.zip -H "Authorization: Bearer <upload_token>" <mailbox-origin><upload_path>`
   Size + SHA-256 are verified while streaming; a mismatch discards
   the file. `<mailbox-origin>` is the scheme+host of your MCP URL.
3. `post_message(sender, recipient, subject, body, attachment_ids=[file_id])`
   — each file attaches to exactly one message.

Receive:

1. `list_inbox` / `get_message` / `ack_message` show `attachments`
   metadata (`file_id`, `filename`, `size`, `sha256`, `content_type`).
2. `create_file_download(file_id)` → `{download_path, download_token, ...}`
   (recipient only, 15 min, reusable for range/retry; a new token
   invalidates the old one).
3. `curl -o file.zip -H "Authorization: Bearer <download_token>" <mailbox-origin><download_path>`
   then verify with `sha256sum`.

Muse-side CLI does all of it streaming:
`mailbox_cli.py send-file ./file.zip --recipient dot --subject "..."`
and `mailbox_cli.py get-file <file_id> --out ./file.zip`
(refuses overwrite without `--force`; verifies size + SHA-256 and
renames atomically). File bytes never pass through the local daemon.

## Workflow

Branch -> PR -> independent review gate -> merge -> deploy is a separate
explicit step with backup + rollback image. Server deploys as a single
replica (SQLite single-writer); see `server/docker-compose.yml` for the
reference deployment shape (host-specific values stay on the host).
