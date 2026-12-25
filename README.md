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

## Workflow

Branch -> PR -> independent review gate -> merge -> deploy is a separate
explicit step with backup + rollback image. Server deploys as a single
replica (SQLite single-writer); see `server/docker-compose.yml` for the
reference deployment shape (host-specific values stay on the host).
