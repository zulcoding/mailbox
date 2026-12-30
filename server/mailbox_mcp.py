"""Mailbox MCP server for Muse <-> Gemini (halotec deploy).

Gemini connects via Customize -> Connectors -> + Custom -> MCP Server URL.
Muse uses the same MCP endpoint as a client. Access control: unguessable
secret path prefix (MAILBOX_PATH_SECRET) + optional bearer token
(MAILBOX_TOKEN, checked if the client sends Authorization/X-API-Key;
Gemini's dialog auth support is being verified, so the secret path is
the primary gate). Store is SQLite (WAL) on a Docker volume; the
legacy JSON file is only a one-time migration source / rollback
backup, never the live store (see the SQLite store note below).
"""
import asyncio, base64, contextvars, fcntl, hashlib, hmac, ipaddress, json, os, re, secrets
import sqlite3, shutil
import socket, ssl, threading, time, urllib.parse, urllib.request, uuid
import http.client
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import (FileResponse, HTMLResponse, JSONResponse,
                                 PlainTextResponse, StreamingResponse)

STORE = Path(os.environ.get("MAILBOX_STORE", "/data/mailbox.json"))
# Slack bridge: webhook URL lives only in env or this mode-600 file on the
# data volume, written via the one-time /slack-setup page. Never logged.
SLACK_WEBHOOK_FILE = STORE.parent / ".slack_webhook"
SLACK_SETUP_DONE = STORE.parent / ".slack_setup_done"
# Slack bot token (xoxb) for the bridge: env file on the data volume,
# mode 600, written via the one-time /slack-token-setup page. Never logged.
SLACK_TOKEN_ENV_FILE = STORE.parent / ".slack_bridge.env"
SLACK_TOKEN_SETUP_DONE = STORE.parent / ".slack_token_setup_done"
SLACK_USER_TOKEN_SETUP_DONE = STORE.parent / ".slack_user_token_setup_done"
SLACK_DOT_TOKEN_SETUP_DONE = STORE.parent / ".slack_dot_token_setup_done"
SECRET = os.environ.get("MAILBOX_PATH_SECRET", "").strip("/")
TOKEN = os.environ.get("MAILBOX_TOKEN", "")
PORT = int(os.environ.get("PORT", "8765"))
MCP_PATH = f"/{SECRET}/mcp" if SECRET else "/mcp"
# Scoped principals (2026-12-15): each gets its OWN secret path, e.g.
# Muse anak, so a leaked child secret cannot read dot/gemini/muse mail.
# Env (server mailbox.env, mode 600, never logged/chat):
#   MAILBOX_PRINCIPAL_SECRETS_JSON={"muse-anak":{"secret":"<unguessable>",
#                                   "send_to":["muse"]}}
# A principal may: list_inbox only its own recipient, post only as itself
# to send_to, ack only its own messages, subscribe events only for itself.
# Slack tools and everything else are denied. The main secret stays admin
# (muse/dot/gemini unchanged) until each migrates to its own principal.
# Simple v1 (2026-12-16): scoped principals for everyone, legacy admin
# retired unless explicitly enabled for migration, Bearer auth primary.
# Startup fails closed when the scoped roster is absent (without the
# explicit migration opt-in), empty, or invalid; act_as delegation is a
# server invariant (rizky only, fixed persona allowlist), never merely a
# config convention, and duplicate credentials are rejected at load.
#   MAILBOX_ADMIN_ENABLED=1        explicit migration opt-in: legacy
#                                  admin secret path (default off)
#   MAILBOX_SECRET_PATH_COMPAT=1   allow /<secret>/mcp (migration only;
#                                  default off, Bearer at /mcp instead)
DEFAULT_SEND_TO = {
    "muse": {"dot", "gemini", "mia-mia", "muse-anak"},
    "dot": {"muse"},
    "gemini": {"muse"},
    "mia-mia": {"muse", "rizky"},
    "muse-anak": {"muse", "rizky"},
    "rizky": {"muse", "dot", "gemini", "mia-mia", "muse-anak"},
}
DEFAULT_ACT_AS = {"rizky": {"muse", "dot", "mia-mia", "muse-anak"}}
# Fixed persona allowlist: config may narrow rizky's act_as set, never
# widen it, and no other principal may delegate at all.
ACT_AS_ALLOWLIST = frozenset(DEFAULT_ACT_AS["rizky"])
_current_principal: contextvars.ContextVar = contextvars.ContextVar(
    "mailbox_principal", default=None)

def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip() == "1"

class _ConfigError(ValueError):
    """Invalid principal configuration. Messages never contain secrets."""

def _name_set(value, field: str, principal: str) -> set:
    if not isinstance(value, (list, tuple, set)):
        raise _ConfigError(
            f"principal {principal!r}: {field} must be a list of names")
    names = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise _ConfigError(
                f"principal {principal!r}: {field} has an invalid name")
        names.add(item.strip().lower())
    return names

def _load_principals() -> dict:
    # Absent roster is distinct from a present-but-broken one: absent is
    # allowed only with the explicit migration admin opt-in (checked by
    # the caller); present-but-empty/invalid always fails startup.
    if "MAILBOX_PRINCIPAL_SECRETS_JSON" not in os.environ:
        return {}
    raw = os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"]
    if not raw.strip():
        raise _ConfigError("principal roster is empty")
    def _no_duplicate_members(pairs):
        # json.loads otherwise folds exact duplicate keys (last wins)
        # before the seen-name/secret checks below ever see them, so a
        # roster like {"muse": {...}, "muse": {...}} would silently
        # shadow the first entry. Reject at parse time, any depth.
        obj = {}
        for key, value in pairs:
            if key in obj:
                # Generic diagnostic only: the member name itself could
                # be (or contain) a credential in a malformed roster,
                # so never echo key or value into startup errors/logs.
                raise _ConfigError(
                    "duplicate JSON member in principal roster")
            obj[key] = value
        return obj
    try:
        data = json.loads(raw, object_pairs_hook=_no_duplicate_members)
    except _ConfigError:
        raise
    except ValueError:
        raise _ConfigError("principal roster is not valid JSON") from None
    if not isinstance(data, dict) or not data:
        raise _ConfigError("principal roster must be a non-empty object")
    principals = {}
    seen_names, seen_secrets = set(), set()
    # A principal credential must not collide with the legacy admin path
    # secret or the bearer token either: one credential, one identity.
    reserved = {s for s in (SECRET, TOKEN) if s}
    for raw_name, cfg in data.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise _ConfigError("principal name is invalid")
        name = raw_name.strip().lower()
        if name in seen_names:
            raise _ConfigError(f"duplicate principal name {name!r}")
        seen_names.add(name)
        if not isinstance(cfg, dict):
            raise _ConfigError(f"principal {name!r}: config must be an object")
        raw_secret = cfg.get("secret")
        if not isinstance(raw_secret, str):
            raise _ConfigError(f"principal {name!r}: secret is missing")
        secret = raw_secret.strip("/")
        if (len(secret) < 24 or "/" in secret
                or any(c.isspace() for c in secret)):
            raise _ConfigError(f"principal {name!r}: secret is invalid")
        # Reject duplicates explicitly, before any path/bearer mapping
        # is built, so a shared credential can never silently shadow
        # another principal. The secret value is never reported.
        if secret in seen_secrets or secret in reserved:
            raise _ConfigError(
                f"principal {name!r}: duplicate credential")
        seen_secrets.add(secret)
        raw_send = cfg.get("send_to")
        send_to = (_name_set(raw_send, "send_to", name)
                   if raw_send is not None
                   else set(DEFAULT_SEND_TO.get(name, set())))
        raw_act = cfg.get("act_as")
        act_as = (_name_set(raw_act, "act_as", name)
                  if raw_act is not None
                  else set(DEFAULT_ACT_AS.get(name, set())))
        if act_as and name != "rizky":
            raise _ConfigError(
                f"principal {name!r}: act_as delegation is rizky-only")
        if not act_as <= ACT_AS_ALLOWLIST:
            raise _ConfigError(
                f"principal {name!r}: act_as persona outside allowlist")
        principals[f"/{secret}/mcp"] = {
            "name": name, "send_to": send_to, "act_as": act_as,
            "secret": secret}
    return principals

try:
    PRINCIPAL_PATHS = _load_principals()
except _ConfigError as exc:
    raise SystemExit(
        f"mailbox: invalid principal configuration: {exc}") from None
PRINCIPALS_BY_NAME = {v["name"]: v for v in PRINCIPAL_PATHS.values()}
# Legacy admin: explicit migration opt-in only. A missing roster must
# never silently re-enable it (fail closed instead).
ADMIN_ENABLED = _flag("MAILBOX_ADMIN_ENABLED")
TOKEN_REQUIRED = _flag("MAILBOX_TOKEN_REQUIRED")
if not PRINCIPAL_PATHS and not ADMIN_ENABLED:
    raise SystemExit(
        "mailbox: scoped principal roster absent; set "
        "MAILBOX_PRINCIPAL_SECRETS_JSON or explicitly opt in to "
        "migration admin with MAILBOX_ADMIN_ENABLED=1")
SECRET_PATH_COMPAT = _flag("MAILBOX_SECRET_PATH_COMPAT")

def _validate_auth_config(*, admin_enabled: bool, secret: str,
                          token: str, token_required: bool,
                          has_principals: bool):
    """Startup auth matrix (Astra #11): return an error string or None.

    The legacy admin opt-in must never start without an effective
    mandatory credential. With no roster, no path secret and no
    mandatory bearer token, MCP_PATH collapses to public /mcp and the
    middleware would label unauthenticated requests admin_path.
    Messages name env vars only, never credential values."""
    if token_required and not token:
        return ("MAILBOX_TOKEN_REQUIRED=1 but MAILBOX_TOKEN is unset; "
                "the token gate would silently stay off")
    # FastMCP installs MCP_PATH as a route even when admin is disabled.
    if "{" in secret or "}" in secret:
        return "MAILBOX_PATH_SECRET must not contain route-template braces"
    # SSE compares the configured path secret even before checking admin mode.
    # Require ASCII for that comparison and exclude controls from the URL.
    if re.search(r"[^\x20-\x7e]", secret):
        return "MAILBOX_PATH_SECRET must contain only printable ASCII"
    if not admin_enabled:
        return None
    if secret and (len(secret) < 24 or "/" in secret
                   or any(c.isspace() for c in secret)):
        return ("MAILBOX_PATH_SECRET is invalid for admin mode "
                "(need >=24 chars, no slash/whitespace)")
    if token != token.strip():
        return "MAILBOX_TOKEN must not have leading or trailing whitespace"
    # Compare-digest on strings requires ASCII. HTTP permits SP and HTAB
    # inside a field value, but not other control characters.
    if re.search(r"[^\t\x20-\x7e]", token):
        return ("MAILBOX_TOKEN must be ASCII with no invalid HTTP header "
                "characters")
    if token and len(token) < 24:
        return ("MAILBOX_TOKEN is too short for admin bearer access "
                "(need >=24 chars)")
    if not secret and not token:
        return ("MAILBOX_ADMIN_ENABLED=1 but neither "
                "MAILBOX_PATH_SECRET nor MAILBOX_TOKEN is set; "
                "admin would have no credential")
    if not secret and not has_principals and not token_required:
        return ("MAILBOX_ADMIN_ENABLED=1 without a principal roster "
                "or MAILBOX_PATH_SECRET requires "
                "MAILBOX_TOKEN_REQUIRED=1; otherwise /mcp is public")
    return None

_auth_config_error = _validate_auth_config(
    admin_enabled=ADMIN_ENABLED, secret=SECRET, token=TOKEN,
    token_required=TOKEN_REQUIRED,
    has_principals=bool(PRINCIPAL_PATHS))
if _auth_config_error:
    raise SystemExit(f"mailbox: invalid auth configuration: "
                     f"{_auth_config_error}")

def _send_to_for(name: str) -> set:
    princ = PRINCIPALS_BY_NAME.get(name)
    return princ["send_to"] if princ else DEFAULT_SEND_TO.get(name, set())

def _redact(text: str) -> str:
    for secret in [SECRET, TOKEN] + [v["secret"]
                                     for v in PRINCIPAL_PATHS.values()]:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text
# MCP Events subscriptions (contain ChatGPT signing secrets): mode-600
# file next to the mailbox store, never logged.
EVENT_SUBS_FILE = STORE.parent / ".event_subscriptions.json"
EVENT_NAME = "mailbox.message.created"

mcp = FastMCP(
    "muse-gemini-mailbox",
    host="0.0.0.0", port=PORT,
    streamable_http_path=MCP_PATH,
    # Behind Traefik TLS; Host header is the public subdomain.
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=False),
)

# --- SQLite store (2026-12-24 CPU diagnosis) ---
# JSON store was 45MB/3406 msgs: every call parsed the whole file and
# every post/ack rewrote it indent=2 (709-711GB BlockIO writes/7h).
# SQLite WAL + indexed queries: post/ack touch one row, list_inbox is
# an indexed recipient query, health count is cached. The JSON file is
# migrated once (count-verified, original kept as rollback backup) and
# never written again. One replica only; the in-process _db_lock
# (threading.RLock) serializes access to the single shared
# connection, and writes run in sqlite3 implicit transactions
# (default isolation_level: BEGIN before DML, commit/rollback via
# `with conn:` / conn.commit()) -- there is no explicit
# BEGIN IMMEDIATE. WAL would let separate-connection readers
# proceed alongside a writer, but in-process reads still wait
# for _db_lock.
DB_PATH = Path(os.environ.get("MAILBOX_STORE_DB",
                              str(STORE.with_suffix(".db"))))
ARCHIVE_DAYS = int(os.environ.get("MAILBOX_ARCHIVE_DAYS", "30"))
_db_lock = threading.RLock()
_db_conn = None
_write_ms = []          # last 100 write durations for alerting
_health_cache = {"at": 0.0, "count": 0}
# Auth-mode usage inventory (compat migration): which transport each
# principal still uses, so compat0/admin0 is decided from data, not
# guesses. Counts + first/last seen per (mode, principal, outcome);
# never secrets. Outcomes keep unlike events apart instead of inflating
# one number: "authenticated" = MCP auth passed (request may still be
# forbidden/invalid RPC), "authorized_rpc" = parseable RPC that also
# passed principal authorization, "stream_connect" = SSE subscriber
# actually registered (not merely authenticated). "rejected_disabled"
# counts a known credential presented on a retired transport (compat
# or admin switched off) so stragglers stay visible after compat0 /
# admin0; the response is unchanged and unknown credentials are never
# counted (attacker-controlled names must not enter the inventory).
# First use of a triple is logged once for operator grep. Counters are
# in-memory and reset on restart, so the window start travels with
# every snapshot: a "full traffic window" claim is only as good as
# window_seconds, never assumed.
_auth_usage = {}
_auth_usage_lock = threading.Lock()
_auth_usage_started_at = int(time.time())

def _auth_window() -> dict:
    now = int(time.time())
    return {"started_at": _auth_usage_started_at, "now": now,
            "window_seconds": max(0, now - _auth_usage_started_at)}

def _note_auth_usage(mode: str, name: str,
                     outcome: str = "authenticated") -> None:
    now = int(time.time())
    with _auth_usage_lock:
        entry = _auth_usage.get((mode, name, outcome))
        if entry is None:
            _auth_usage[(mode, name, outcome)] = {
                "count": 1, "first_seen": now, "last_seen": now}
            first = True
        else:
            entry["count"] += 1
            entry["last_seen"] = now
            first = False
    if first:
        print(f"mailbox-auth: first use mode={mode} principal={name} "
              f"outcome={outcome}", flush=True)

def _auth_usage_snapshot() -> list:
    with _auth_usage_lock:
        return [{"mode": mode, "principal": name, "outcome": outcome,
                 **entry}
                for (mode, name, outcome), entry
                in sorted(_auth_usage.items())]

def _auth_mode_totals(
        include_rejected_disabled: bool = False) -> dict:
    # Primary events only (one per authenticated MCP request / connected
    # stream); authorized_rpc is a subset of authenticated and must not
    # double-count the mode total. The admin inventory opts in to
    # rejected_disabled so its auth_modes reconcile with auth_outcomes
    # (which carry rejected_disabled there); /healthz must not, where a
    # moving rejected counter would oracle known vs unknown credentials.
    outcomes = ("authenticated", "stream_connect")
    if include_rejected_disabled:
        outcomes += ("rejected_disabled",)
    totals = {}
    for row in _auth_usage_snapshot():
        if row["outcome"] in outcomes:
            totals[row["mode"]] = totals.get(row["mode"], 0) + row["count"]
    return totals

def _auth_outcome_totals(
        include_rejected_disabled: bool = False) -> dict:
    # rejected_disabled is admin-only: on the unauthenticated /healthz
    # surface it would be a known-vs-unknown credential oracle (probe a
    # retired transport, watch the counter move), defeating the uniform
    # response on the paths that have one (principal secret-path /
    # bearer-admin; admin path is 403-vs-404 distinguishable already).
    # Only the admin inventory tool may include it.
    totals = {}
    for row in _auth_usage_snapshot():
        if row["outcome"] == "rejected_disabled" \
                and not include_rejected_disabled:
            continue
        key = f"{row['mode']}:{row['outcome']}"
        totals[key] = totals.get(key, 0) + row["count"]
    return totals

def _db():
    global _db_conn
    if _db_conn is not None:
        return _db_conn
    with _db_lock:
        if _db_conn is not None:
            return _db_conn
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(DB_PATH), check_same_thread=False,
                               timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("""CREATE TABLE IF NOT EXISTS messages(
            id TEXT PRIMARY KEY, thread_id TEXT, sender TEXT,
            recipient TEXT, subject TEXT, body TEXT, created_at TEXT,
            read INTEGER DEFAULT 0, command_id TEXT, posted_by TEXT,
            payload TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS messages_archive(
            id TEXT PRIMARY KEY, payload TEXT NOT NULL,
            archived_at TEXT)""")
        conn.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,"
                     " v TEXT)")
        # File attachments: metadata only; blobs live on disk volume.
        conn.execute("""CREATE TABLE IF NOT EXISTS files(
            id TEXT PRIMARY KEY, sender TEXT, recipient TEXT,
            filename TEXT, size INTEGER, sha256 TEXT, content_type TEXT,
            state TEXT, message_id TEXT, upload_token_hash TEXT,
            upload_expires_at TEXT, download_token_hash TEXT,
            download_expires_at TEXT, created_at TEXT, expires_at TEXT)""")
        for idx in (
            "CREATE INDEX IF NOT EXISTS idx_files_sender"
            " ON files(sender, state, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_files_recipient"
            " ON files(recipient, state, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_files_message"
            " ON files(message_id)",
        ):
            conn.execute(idx)
        for idx in (
            "CREATE INDEX IF NOT EXISTS idx_msg_recipient"
            " ON messages(recipient, read, created_at)",
            "CREATE INDEX IF NOT EXISTS idx_msg_sender"
            " ON messages(sender, created_at)",
            "CREATE INDEX IF NOT EXISTS idx_msg_thread"
            " ON messages(thread_id)",
            "CREATE INDEX IF NOT EXISTS idx_msg_command"
            " ON messages(command_id, posted_by)",
        ):
            conn.execute(idx)
        # Archive lookup fields live only inside payload JSON; without
        # expression indexes the per-post id/thread collision check,
        # command dedupe, thread scoping, and archive inbox pages scan
        # the whole archive under _db_lock (issue #24). Expressions
        # must match the query text exactly for SQLite to use them.
        # A pre-existing malformed payload must not block startup:
        # index build then fails and lookups degrade to the old scan;
        # IF NOT EXISTS retries on the next start.
        for idx in (
            "CREATE INDEX IF NOT EXISTS idx_archive_command"
            " ON messages_archive(json_extract(payload,'$.command_id'),"
            " json_extract(payload,'$._posted_by'))",
            "CREATE INDEX IF NOT EXISTS idx_archive_thread"
            " ON messages_archive(json_extract(payload,'$.thread_id'))",
            "CREATE INDEX IF NOT EXISTS idx_archive_recipient"
            " ON messages_archive("
            "lower(trim(json_extract(payload,'$.recipient'))),"
            " lower(trim(json_extract(payload,'$.sender'))),"
            " json_extract(payload,'$.created_at'))",
        ):
            try:
                conn.execute(idx)
            except sqlite3.Error as exc:
                print("mailbox-store: archive index skipped"
                      f" err={type(exc).__name__}", flush=True)
                break
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        migrated = conn.execute(
            "SELECT v FROM meta WHERE k='migrated_from_json'").fetchone()
        if count == 0 and not migrated and STORE.exists():
            raw = STORE.read_bytes()
            msgs = json.loads(raw)
            backup = STORE.with_name(
                STORE.name + ".pre-sqlite-" +
                datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
            shutil.copy2(STORE, backup)
            with conn:
                for m in msgs:
                    _insert_row(conn, m)
                got = conn.execute(
                    "SELECT COUNT(*) FROM messages").fetchone()[0]
                if got != len(msgs):
                    # Inside the transaction: mismatch (e.g. duplicate
                    # legacy ids) rolls back rows AND meta, so a retry
                    # after fixing JSON re-migrates cleanly instead of
                    # silently serving a truncated DB (Gemini R8 P2).
                    raise RuntimeError(
                        f"sqlite migration count mismatch {got}"
                        f" != {len(msgs)}")
                conn.execute(
                    "INSERT OR REPLACE INTO meta VALUES"
                    "('migrated_from_json', ?)",
                    (json.dumps({"count": len(msgs),
                                 "sha256": hashlib.sha256(raw).hexdigest(),
                                 "backup": backup.name}),))
            print(f"mailbox-store: migrated {got} messages JSON->SQLite,"
                  f" backup={backup.name}", flush=True)
        if migrated and STORE.exists() and os.environ.get(
                "MAILBOX_FORCE_SQLITE", "") != "1":
            try:
                meta_sha = json.loads(migrated[0]).get("sha256")
            except Exception:
                meta_sha = None
            if meta_sha and hashlib.sha256(
                    STORE.read_bytes()).hexdigest() != meta_sha:
                conn.close()
                raise SystemExit(
                    "mailbox-store: JSON changed since SQLite migration "
                    "(rollback export or authoritative JSON edit); "
                    "refusing to serve stale SQLite. Quarantine the "
                    "SQLite DB files and restart to re-import JSON "
                    "under freeze, or set MAILBOX_FORCE_SQLITE=1 only "
                    "after proving SQLite is authoritative.")
        _db_conn = conn
        if ARCHIVE_DAYS > 0:
            try:
                _archive_old_locked(conn, ARCHIVE_DAYS)
            except Exception as exc:
                print(f"mailbox-store: archive failed"
                      f" err={type(exc).__name__}", flush=True)
        return conn

def _insert_row(conn, m):
    conn.execute(
        "INSERT OR REPLACE INTO messages(id,thread_id,sender,recipient,"
        "subject,body,created_at,read,command_id,posted_by,payload)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (m.get("id"), m.get("thread_id"), _norm_name(m.get("sender")),
         _norm_name(m.get("recipient")), m.get("subject"), m.get("body"),
         m.get("created_at"), 1 if m.get("read") else 0,
         m.get("command_id"), m.get("_posted_by"),
         json.dumps({k: v for k, v in m.items() if k != "body"},
                    ensure_ascii=False)))

def _archive_old_locked(conn, days):
    cutoff = (datetime.now(timezone.utc)
              - timedelta(days=days)).isoformat()
    with conn:
        rows = conn.execute(
            "SELECT id,payload,body FROM messages"
            " WHERE read=1 AND created_at < ?", (cutoff,)).fetchall()
        for r in rows:
            conn.execute(
                "INSERT OR IGNORE INTO messages_archive"
                "(id,payload,archived_at) VALUES(?,?,?)",
                (r[0], json.dumps(_row_msg((r[1], r[2])), ensure_ascii=False),
                 datetime.now(timezone.utc).isoformat()))
        moved = len(rows)
        conn.execute(
            "DELETE FROM messages WHERE read=1 AND created_at < ?"
            " AND id IN (SELECT id FROM messages_archive)", (cutoff,))
    if moved:
        print(f"mailbox-store: archived {moved} read messages"
              f" older than {days}d", flush=True)
    return moved

def _timed_write(fn):
    start = time.monotonic()
    try:
        return fn()
    finally:
        ms = (time.monotonic() - start) * 1000
        _write_ms.append(ms)
        del _write_ms[:-100]
        avg = sum(_write_ms) / len(_write_ms)
        if len(_write_ms) >= 20 and avg > 250:
            print(f"mailbox-store: ALERT write avg {avg:.0f}ms"
                  f" over last {len(_write_ms)} writes", flush=True)

def _row_msg(row):
    m = json.loads(row[0])
    if len(row) > 1 and row[1] is not None:
        m["body"] = row[1]
    return m

def _msg_by_id(message_id, *, include_archive=True):
    with _db_lock:
        row = _db().execute("SELECT payload, body FROM messages WHERE id=?",
                            (message_id,)).fetchone()
        if row:
            return _row_msg(row)
        if include_archive:
            row = _db().execute(
                "SELECT payload FROM messages_archive WHERE id=?",
                (message_id,)).fetchone()
            if row:
                return json.loads(row[0])
    return None

def _command_lookup(command_id, actor):
    """Dedupe/status lookup across live + archive (archived commands
    must still dedupe, never re-post)."""
    with _db_lock:
        row = _db().execute(
            "SELECT payload, body FROM messages"
            " WHERE command_id=? AND posted_by=?",
            (command_id, actor)).fetchone()
        if row:
            return _row_msg(row)
        row = _db().execute(
            "SELECT payload FROM messages_archive"
            " WHERE json_extract(payload,'$.command_id')=?"
            " AND json_extract(payload,'$._posted_by')=?",
            (command_id, actor)).fetchone()
        return json.loads(row[0]) if row else None

def _load():
    # Compat full load (cold paths only); hot paths use indexed queries.
    with _db_lock:
        rows = _db().execute(
            "SELECT payload, body FROM messages ORDER BY rowid").fetchall()
    return [_row_msg(r) for r in rows]

@contextmanager
def _file_lock(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_name(path.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield

def _save_json(path, data, *, locked=False):
    if not locked:
        with _file_lock(path):
            return _save_json(path, data, locked=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent,
                                         prefix=path.name + ".",
                                         suffix=".tmp", delete=False) as fh:
            tmp = Path(fh.name)
            json.dump(data, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)

def _save(msgs, *, locked=False):
    # Compat replace-all; hot paths insert/update single rows instead.
    def _do():
        with _db_lock, _db() as conn:
            conn.execute("DELETE FROM messages")
            for m in msgs:
                _insert_row(conn, m)
    _timed_write(_do)

# --- MCP Events (OpenAI plugins/build/mcp-events) ---
# FastMCP exposes tools only: no custom JSON-RPC methods and no way to
# add an `events` capability. A thin ASGI middleware (bottom of file)
# therefore intercepts events/list|subscribe|unsubscribe on the same
# authenticated endpoint and injects capabilities.events into the
# initialize response; every other request passes through untouched.
# Delivery is signed-webhook only (Standard Webhooks). Payload carries
# message id + recipient only (Dot contract 2026-12-13): no body, no
# subject, no token. Dot then reads the message via list_inbox.
_verified_callbacks: dict[str, float] = {}  # key -> monotonic expiry

def _event_definition() -> dict:
    return {
        "name": EVENT_NAME,
        "description": ("A new message was posted to the mailbox for the "
                        "given recipient. Payload has the message id and "
                        "recipient only; read it with list_inbox."),
        "delivery": ["webhook"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient": {"type": "string",
                              "description": "Mailbox recipient to watch, "
                                             "e.g. 'dot'."},
                "task_key": {"type": "string",
                             "description": "Optional subscriber "
                                            "correlation label, echoed in "
                                            "the payload."},
            },
            "required": ["recipient"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "message_id": {"type": "string"},
                "recipient": {"type": "string"},
                "task_key": {"type": "string"},
            },
            "required": ["message_id", "recipient"],
            "additionalProperties": False,
        },
    }

def _load_subs() -> list:
    try:
        return json.loads(EVENT_SUBS_FILE.read_text())
    except (OSError, ValueError):
        return []

def _save_subs(subs: list, *, locked=False) -> None:
    _save_json(EVENT_SUBS_FILE, subs, locked=locked)

def _sign(secret: str, webhook_id: str, timestamp: int,
          body: bytes) -> str:
    key = base64.b64decode(secret[len("whsec_"):])
    signed = f"{webhook_id}.{timestamp}.".encode() + body
    sig = hmac.new(key, signed, hashlib.sha256).digest()
    return "v1," + base64.b64encode(sig).decode()

def _allow_private_callbacks() -> bool:
    # Test-only escape hatch (local mock callback). Never set in prod.
    return os.environ.get("MAILBOX_EVENTS_ALLOW_PRIVATE_CALLBACKS") == "1"

def _resolve_public(host: str, port: int) -> str:
    """Resolve host, require every answer to be a public IP (SSRF guard),
    return one validated IP to connect to."""
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ValueError("dns_no_result")
    if not _allow_private_callbacks():
        for ip in ips:
            if not ipaddress.ip_address(ip).is_global:
                raise ValueError("non_public_callback")
    return ips[0]

def _post_webhook(url: str, body: bytes, headers: dict,
                  timeout: float = 10.0) -> tuple[int, bytes]:
    """POST to a validated IP (TLS SNI/hostname preserved), no redirects.
    Raises ValueError(reason) for a rejected callback URL."""
    parts = urllib.parse.urlsplit(url)
    allow_private = _allow_private_callbacks()
    if parts.scheme not in (("https", "http") if allow_private
                            else ("https",)):
        raise ValueError("callback_must_be_https")
    if not parts.hostname or parts.username or parts.password:
        raise ValueError("invalid_callback_url")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    ip = _resolve_public(parts.hostname, port)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    hdrs = dict(headers)
    hdrs["Host"] = parts.netloc
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, port,
                                           timeout=timeout)
        raw = socket.create_connection((ip, port), timeout=timeout)
        conn.sock = ssl.create_default_context().wrap_socket(
            raw, server_hostname=parts.hostname)
    else:
        conn = http.client.HTTPConnection(parts.hostname, port,
                                          timeout=timeout)
        conn.sock = socket.create_connection((ip, port), timeout=timeout)
    try:
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read(65536)
    finally:
        conn.close()

def _webhook_headers(sub: dict, webhook_id: str, body: bytes) -> dict:
    ts = int(time.time())
    sigs = [_sign(sub["secret"], webhook_id, ts, body)]
    prev, prev_until = sub.get("previous_secret"), sub.get("previous_until", 0)
    if prev and time.time() < prev_until:  # secret-rotation window
        sigs.append(_sign(prev, webhook_id, ts, body))
    return {"Content-Type": "application/json",
            "webhook-id": webhook_id,
            "webhook-timestamp": str(ts),
            "webhook-signature": " ".join(sigs),
            "X-MCP-Subscription-Id": sub["id"]}

def _verify_callback(sub: dict) -> str | None:
    """Signed single-use challenge; None on success, else reason string.
    Successful verification is cached (principal+url+secret) for 1h."""
    cache_key = hashlib.sha256(
        f"mailbox|{sub['url']}|{sub['secret']}".encode()).hexdigest()
    if _verified_callbacks.get(cache_key, 0) > time.monotonic():
        return None
    challenge = secrets.token_urlsafe(32)
    body = json.dumps({"type": "verification",
                       "challenge": challenge}).encode()
    webhook_id = "msg_verification_" + uuid.uuid4().hex
    try:
        status, resp_body = _post_webhook(
            sub["url"], body, _webhook_headers(sub, webhook_id, body))
    except ValueError as exc:
        return str(exc)
    except Exception:
        return "timeout"
    if not 200 <= status < 300:
        return "challenge_failed"
    try:
        echoed = json.loads(resp_body).get("challenge", "")
    except ValueError:
        return "challenge_failed"
    if not hmac.compare_digest(str(echoed), challenge):
        return "challenge_failed"
    _verified_callbacks[cache_key] = time.monotonic() + 3600
    return None

def _deliver_event(sub: dict, event: dict) -> None:
    """Retry transient failures with backoff; same eventId, fresh
    timestamp/signature per attempt; never retry 410/413."""
    body = json.dumps(event).encode()
    base = float(os.environ.get("MAILBOX_EVENTS_RETRY_BASE_SECONDS", "1"))
    for attempt in range(5):
        if attempt:
            time.sleep(base * (2 ** (attempt - 1)))
        try:
            status, _ = _post_webhook(
                sub["url"], body,
                _webhook_headers(sub, event["eventId"], body))
        except Exception:
            status = 0
        if 200 <= status < 300:
            print(f"mcp-events: delivered {event['eventId']} "
                  f"sub={sub['id']} attempt={attempt + 1}", flush=True)
            return
        if status in (410, 413):
            break
    print(f"mcp-events: delivery failed {event['eventId']} "
          f"sub={sub['id']} status={status}", flush=True)

def _notify_event_subscribers(msg: dict) -> None:
    now = datetime.now(timezone.utc)
    subs = _load_subs()
    for sub in subs:
        args = sub.get("arguments", {})
        if str(args.get("recipient", "")).strip().lower() != msg["recipient"]:
            continue
        if sub.get("expires_at") and sub["expires_at"] <= now.isoformat():
            continue
        # Deterministic eventId: one message = one event per subscription.
        event_id = "evt_" + hashlib.sha256(
            f"{sub['id']}|{msg['id']}".encode()).hexdigest()[:32]
        data = {"message_id": msg["id"], "recipient": msg["recipient"]}
        if args.get("task_key"):
            data["task_key"] = args["task_key"]
        event = {"eventId": event_id, "name": EVENT_NAME,
                 "timestamp": msg["created_at"], "data": data,
                 "cursor": None}
        threading.Thread(target=_deliver_event, args=(sub, event),
                         daemon=True).start()

# --- SSE event stream (2026-12-25, Rizky approved) ---
# Additive to webhook events: GET /<secret>/events/stream?recipient=<name>
# Auth identical to the MCP endpoint (secret path primary; principal
# secret may watch only itself; admin secret any recipient; TOKEN gate
# if presented/required). In-process pub/sub: replicas=1 only, events
# are best-effort (a disconnected subscriber misses events; poll/list
# stays the source of truth). Payload carries message_id, recipient,
# sender, created_at only -- never subject/body/secret/token.
SSE_MAX_SUBSCRIBERS_PER_RECIPIENT = 8
SSE_QUEUE_MAX = 64
_sse_subscribers: dict[str, set] = {}
_sse_lock = threading.Lock()

class _SseSubscriber:
    __slots__ = ("recipient", "queue", "loop", "closed")

    def __init__(self, recipient: str, loop):
        self.recipient = recipient
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=SSE_QUEUE_MAX)
        self.loop = loop
        self.closed = False

def _sse_register(sub: _SseSubscriber) -> bool:
    """False when the per-recipient cap is already reached."""
    with _sse_lock:
        subs = _sse_subscribers.setdefault(sub.recipient, set())
        if len(subs) >= SSE_MAX_SUBSCRIBERS_PER_RECIPIENT:
            return False
        subs.add(sub)
        return True

def _sse_unregister(sub: _SseSubscriber) -> None:
    with _sse_lock:
        subs = _sse_subscribers.get(sub.recipient)
        if subs is not None:
            subs.discard(sub)
            if not subs:
                del _sse_subscribers[sub.recipient]

def _sse_offer(sub: _SseSubscriber, payload: dict) -> None:
    """Runs in the subscriber's event loop. A slow consumer whose
    bounded queue is full is dropped (closed + unregistered), never
    allowed to block post_message."""
    if sub.closed:
        return
    try:
        sub.queue.put_nowait(payload)
    except asyncio.QueueFull:
        sub.closed = True
        _sse_unregister(sub)
        while not sub.queue.empty():
            sub.queue.get_nowait()
        sub.queue.put_nowait(None)  # wake the generator to exit

def _publish_sse(msg: dict) -> None:
    with _sse_lock:
        subs = list(_sse_subscribers.get(msg["recipient"], ()))
    if not subs:
        return
    payload = {"message_id": msg["id"], "recipient": msg["recipient"],
               "sender": msg["sender"], "created_at": msg["created_at"]}
    for sub in subs:
        try:
            sub.loop.call_soon_threadsafe(_sse_offer, sub, payload)
        except RuntimeError:  # subscriber loop already closed
            sub.closed = True
            _sse_unregister(sub)

def _sse_heartbeat_seconds() -> float:
    try:
        return max(0.05, float(os.environ.get(
            "MAILBOX_SSE_HEARTBEAT_SECONDS", "25")))
    except ValueError:
        return 25.0

async def _sse_stream(sub: _SseSubscriber):
    try:
        yield ("event: ready\ndata: "
               + json.dumps({"recipient": sub.recipient}) + "\n\n")
        while not sub.closed:
            try:
                payload = await asyncio.wait_for(
                    sub.queue.get(), _sse_heartbeat_seconds())
            except asyncio.TimeoutError:
                yield ": heartbeat\n\n"
                continue
            if payload is None:  # dropped as slow consumer
                break
            yield ("event: message\ndata: "
                   + json.dumps(payload) + "\n\n")
    finally:
        sub.closed = True
        _sse_unregister(sub)

def _sse_authenticate(secret_part, recipient: str, headers: dict):
    """Shared auth semantics with the MCP endpoint (Dot R1 P2):
    - Bearer at /events/stream: principal secret = own recipient only;
      TOKEN = admin (only when ADMIN_ENABLED, same as /mcp).
    - Secret-in-URL /<secret>/events/stream: admin secret mirrors
      MCP_PATH (ADMIN_ENABLED required); principal secret ONLY when
      MAILBOX_SECRET_PATH_COMPAT=1, otherwise uniform 404 exactly like
      an unknown secret (no oracle, no expanded transport authority).
    - TOKEN gate mirrors MCP for the admin path (presented-wrong or
      required-missing = 401; authenticated principals exempt).
    Returns (status, principal_or_None, mode_or_None); 200 = allowed.
    Does NOT count successful usage: the caller notes stream_connect
    only after the subscriber actually registers, so method/recipient/
    cap rejections never inflate the inventory. The one exception is
    rejected_disabled (known credential, retired transport), noted
    here because only this function knows both facts. Response
    uniformity is per-path, not blanket (Astra P2): principal
    secret-path (404) and bearer-admin (401) stay byte-identical to
    the unknown-credential case, but the SSE admin path deliberately
    mirrors the MCP legacy admin path -- known-disabled returns 403
    vs unknown-secret 404, so that one IS distinguishable."""
    auth = headers.get("authorization", "")
    bearer = auth[7:] if auth.lower().startswith("bearer ") else ""
    if secret_part is None:  # /events/stream, bearer only
        if not bearer:
            return 401, None, None
        for cand in PRINCIPAL_PATHS.values():
            if hmac.compare_digest(bearer, cand["secret"]):
                if recipient != cand["name"]:
                    return 403, None, None
                return 200, cand, "sse_bearer_principal"
        if ADMIN_ENABLED and TOKEN and hmac.compare_digest(bearer, TOKEN):
            return 200, None, "sse_bearer_admin"
        if TOKEN and hmac.compare_digest(bearer, TOKEN):
            _note_auth_usage("sse_bearer_admin", "admin",
                             outcome="rejected_disabled")
        return 401, None, None
    principal = None
    for cand in PRINCIPAL_PATHS.values():
        if hmac.compare_digest(secret_part, cand["secret"]):
            principal = cand
            break
    is_admin = bool(SECRET) and hmac.compare_digest(secret_part, SECRET)
    if principal is None and not is_admin:
        return 404, None, None
    if principal is not None and not SECRET_PATH_COMPAT:
        _note_auth_usage("sse_secret_path_principal", principal["name"],
                         outcome="rejected_disabled")
        return 404, None, None  # bearer-only default, uniform with unknown
    if is_admin and not ADMIN_ENABLED:
        _note_auth_usage("sse_admin_path", "admin",
                         outcome="rejected_disabled")
        # legacy admin retired, same as MCP path: 403, NOT uniform
        # with the unknown-secret 404 above (see docstring).
        return 403, None, None
    if principal is not None and recipient != principal["name"]:
        return 403, None, None
    if TOKEN and principal is None:
        presented = bearer or headers.get("x-api-key", "")
        if (presented and not hmac.compare_digest(presented, TOKEN)) \
                or (TOKEN_REQUIRED and not presented):
            return 401, None, None
    mode = ("sse_secret_path_principal" if principal is not None
            else "sse_admin_path")
    return 200, principal, mode

async def _handle_sse(scope, receive, send, headers: dict) -> None:
    parts = scope["path"].strip("/").split("/")
    secret_part = (urllib.parse.unquote(parts[0])
                   if len(parts) == 3 else None)
    query = urllib.parse.parse_qs(
        scope.get("query_string", b"").decode("utf-8", "replace"))
    recipient = _norm_name((query.get("recipient") or [""])[0])
    status, _principal, sse_mode = _sse_authenticate(
        secret_part, recipient, headers)
    if status != 200:
        error = {401: "unauthorized", 403: "forbidden"}.get(
            status, "not_found")
        return await JSONResponse({"error": error}, status_code=status)(
            scope, receive, send)
    if scope["method"] != "GET":
        return await JSONResponse({"error": "method_not_allowed"},
                                  status_code=405)(scope, receive, send)
    if not re.fullmatch(r"[a-z0-9._-]{1,64}", recipient):
        return await JSONResponse({"error": "invalid_recipient"},
                                  status_code=400)(scope, receive, send)
    sub = _SseSubscriber(recipient, asyncio.get_running_loop())
    if not _sse_register(sub):
        return await JSONResponse({"error": "too_many_subscribers"},
                                  status_code=429)(scope, receive, send)
    _note_auth_usage(sse_mode,
                     _principal["name"] if _principal else "admin",
                     outcome="stream_connect")
    try:
        response = StreamingResponse(
            _sse_stream(sub), media_type="text/event-stream",
            headers={"Cache-Control": "no-cache",
                     "X-Accel-Buffering": "no",
                     "Connection": "keep-alive"})
        await response(scope, receive, send)
    finally:
        # Neon P2: abort before the generator starts (e.g. send fails
        # on response.start) never runs _sse_stream's finally, so the
        # handler owns unregister; 8 such aborts must not leak the
        # per-recipient cap until restart. Idempotent with generator.
        sub.closed = True
        _sse_unregister(sub)

class _RpcError(Exception):
    def __init__(self, code: int, message: str, data: dict | None = None):
        self.code, self.message, self.data = code, message, data

def _validate_subscribe_params(params: dict) -> tuple[dict, dict]:
    if params.get("name") != EVENT_NAME:
        raise _RpcError(-32602, f"unknown event: {params.get('name')!r}")
    args = params.get("arguments") or {}
    if not isinstance(args, dict) or set(args) - {"recipient", "task_key"}:
        raise _RpcError(-32602, "arguments must be recipient[/task_key]")
    recipient = str(args.get("recipient", "")).strip().lower()
    if not recipient:
        raise _RpcError(-32602, "arguments.recipient is required")
    clean_args = {"recipient": recipient}
    if args.get("task_key"):
        clean_args["task_key"] = str(args["task_key"])
    delivery = params.get("delivery") or {}
    if delivery.get("mode") != "webhook":
        raise _RpcError(-32602, "only webhook delivery is supported")
    url, secret = str(delivery.get("url", "")), str(delivery.get("secret", ""))
    if not secret.startswith("whsec_"):
        raise _RpcError(-32602, "delivery.secret must start with whsec_")
    try:
        key_len = len(base64.b64decode(secret[len("whsec_"):],
                                       validate=True))
    except Exception:
        raise _RpcError(-32602, "delivery.secret is not valid base64")
    if not 24 <= key_len <= 64:
        raise _RpcError(-32602, "delivery.secret must decode to 24-64 bytes")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not _allow_private_callbacks():
        raise _RpcError(-32602, "delivery.url must be https")
    if not parts.hostname:
        raise _RpcError(-32602, "delivery.url is invalid")
    return clean_args, {"url": url, "secret": secret}

def _subscription_id(url: str, args: dict) -> str:
    # Single-tenant server: the secret path is the authenticated
    # principal. Deterministic + canonical-JSON args => idempotent.
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(
        f"mailbox|{url}|{EVENT_NAME}|{canonical}".encode()).hexdigest()
    return "sub_" + digest[:32]

def _grant_expiry(params: dict) -> datetime:
    ttl_ms = params.get("ttlMs")
    if isinstance(ttl_ms, (int, float)) and ttl_ms > 0:
        seconds = min(max(ttl_ms / 1000, 300), 90 * 86400)
    else:  # omitted or null: grant a finite default lifetime
        seconds = 30 * 86400
    return datetime.now(timezone.utc) + timedelta(seconds=seconds)

async def _handle_events_method(method: str, params: dict) -> dict:
    if method == "events/list":
        return {"events": [_event_definition()]}
    if method == "events/subscribe":
        args, delivery = _validate_subscribe_params(params)
        sub_id = _subscription_id(delivery["url"], args)
        expires = _grant_expiry(params)
        sub = {"id": sub_id, "name": EVENT_NAME, "arguments": args,
               "url": delivery["url"], "secret": delivery["secret"],
               "expires_at": expires.isoformat()}
        existing = next((s for s in _load_subs() if s["id"] == sub_id), None)
        if existing and existing.get("secret") != sub["secret"]:
            sub["previous_secret"] = existing["secret"]
            sub["previous_until"] = time.time() + 600
        reason = await asyncio.to_thread(_verify_callback, sub)
        if reason:
            raise _RpcError(-32015, "callback verification failed",
                            {"reason": reason})
        with _file_lock(EVENT_SUBS_FILE):
            subs = [s for s in _load_subs() if s["id"] != sub_id]
            subs.append(sub)
            _save_subs(subs, locked=True)
        print(f"mcp-events: subscribed {sub_id} "
              f"recipient={args['recipient']}", flush=True)
        return {"id": sub_id,
                "refreshBefore": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "cursor": None, "truncated": False}
    if method == "events/unsubscribe":
        args = params.get("arguments") or {}
        clean = {"recipient": str(args.get("recipient", "")).strip().lower()}
        if args.get("task_key"):
            clean["task_key"] = str(args["task_key"])
        url = str((params.get("delivery") or {}).get("url", ""))
        sub_id = _subscription_id(url, clean)
        with _file_lock(EVENT_SUBS_FILE):
            _save_subs([s for s in _load_subs() if s["id"] != sub_id],
                       locked=True)
        return {}
    raise _RpcError(-32601, f"method not found: {method}")


# Public landing + Muse (B-bot) app icon (Rizky 2026-12-27: use Muse
# icon on app). No message data here; MCP routes stay authenticated.
STATIC_DIR = Path(__file__).parent / "static"
PUBLIC_PATHS = {"/", "/favicon.ico", "/icon-180.png", "/icon-192.png",
                "/icon-512.png", "/manifest.webmanifest", "/healthz"}
_LANDING = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mailbox — Muse</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="apple-touch-icon" sizes="180x180" href="/icon-180.png">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#0b1220"></head>
<body style="font-family:system-ui,sans-serif;background:#0b1220;color:#e5eefc;
display:grid;place-items:center;min-height:100vh;margin:0;text-align:center">
<main><img src="/icon-192.png" alt="Muse B-bot" width="128" height="128"
style="border-radius:28px"><h1>Mailbox</h1>
<p>Muse agent mailbox &middot; mailbox.rizeva.my.id</p>
<p><a href="/healthz" style="color:#7dd3fc">health</a></p></main>
</body></html>"""

@mcp.custom_route("/", methods=["GET"])
async def landing(request: Request):
    return HTMLResponse(_LANDING)

@mcp.custom_route("/favicon.ico", methods=["GET"])
async def favicon(request: Request):
    return FileResponse(STATIC_DIR / "favicon.ico",
                        media_type="image/x-icon")

@mcp.custom_route("/icon-{size}.png", methods=["GET"])
async def app_icon(request: Request):
    size = request.path_params["size"]
    if size not in ("180", "192", "512"):
        return PlainTextResponse("not found", status_code=404)
    return FileResponse(STATIC_DIR / f"icon-{size}.png",
                        media_type="image/png")

@mcp.custom_route("/manifest.webmanifest", methods=["GET"])
async def manifest(request: Request):
    return JSONResponse({
        "name": "Mailbox — Muse", "short_name": "Mailbox",
        "start_url": "/", "display": "standalone",
        "background_color": "#0b1220", "theme_color": "#0b1220",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192",
             "type": "image/png"},
            {"src": "/icon-512.png", "sizes": "512x512",
             "type": "image/png"}]},
        media_type="application/manifest+json")

@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(request: Request):
    now = time.monotonic()
    if now - _health_cache["at"] > 5:
        with _db_lock:
            _health_cache["count"] = _db().execute(
                "SELECT COUNT(*) FROM messages").fetchone()[0]
        _health_cache["at"] = now
    avg = (sum(_write_ms) / len(_write_ms)) if _write_ms else 0
    return JSONResponse({"ok": True, "service": "muse-gemini-mailbox",
                         "messages": _health_cache["count"],
                         "store": "sqlite-wal",
                         # Aggregate auth-mode totals only (no principal
                         # names/timing): compat0 readiness at a glance.
                         # rejected_disabled excluded (admin-only): here
                         # it would oracle known vs unknown credentials.
                         "auth_modes": _auth_mode_totals(),
                         "auth_outcomes": _auth_outcome_totals(),
                         # Window length only (no start timestamp on the
                         # aggregate surface): counters reset on restart,
                         # so totals mean nothing without their window.
                         "auth_window_seconds":
                             _auth_window()["window_seconds"],
                         "write_avg_ms": round(avg, 1)})

@mcp.custom_route("/setup/{token}", methods=["GET"])
async def setup(request: Request):
    # One-time handoff: while MAILBOX_SETUP_PAGE is set on the server,
    # opening /setup/<token> returns the full MCP URL so a browser agent
    # can copy it into Gemini's connect dialog without the secret ever
    # passing through chat. Remove the env var right after setup.
    expected = os.environ.get("MAILBOX_SETUP_PAGE", "")
    if not ADMIN_ENABLED or not expected or not hmac.compare_digest(
            request.path_params.get("token", ""), expected):
        return PlainTextResponse("not found", status_code=404)
    return PlainTextResponse(
        f"https://mailbox.halotec.my.id/{SECRET}/mcp")

@mcp.custom_route("/setup-anak/{token}", methods=["GET"])
async def setup_anak(request: Request):
    # Same one-time handoff for the muse-anak scoped secret only, while
    # MAILBOX_SETUP_PAGE_MUSE_ANAK is set. Remove env var after setup.
    expected = os.environ.get("MAILBOX_SETUP_PAGE_MUSE_ANAK", "")
    if not expected or not hmac.compare_digest(
            request.path_params.get("token", ""), expected):
        return PlainTextResponse("not found", status_code=404)
    for path, principal in PRINCIPAL_PATHS.items():
        if principal["name"] == "muse-anak":
            return PlainTextResponse(
                f"https://mailbox.halotec.my.id{path}")
    return PlainTextResponse("not found", status_code=404)

def _slack_webhook_url() -> str:
    url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if url:
        return url
    try:
        return SLACK_WEBHOOK_FILE.read_text().strip()
    except OSError:
        return ""

def _notify_slack(msg: dict) -> None:
    """Bridge mailbox -> Slack #dot-mailbox (id+subject only, no body).
    The Slack message triggers ChatGPT Work 'Process Dot mailbox'."""
    url = _slack_webhook_url()
    if not url:
        print("slack bridge: webhook not configured, skip", flush=True)
        return
    text = (f"[dot-mailbox] pesan baru untuk dot id={msg['id']} "
            f"dari {msg['sender']}: {msg['subject']}")
    req = urllib.request.Request(
        url, data=json.dumps({"text": text}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"slack bridge: notified id={msg['id']} "
                  f"status={resp.status}", flush=True)
    except Exception as exc:  # never log the URL
        print(f"slack bridge: notify failed id={msg['id']} "
              f"err={type(exc).__name__}", flush=True)

@mcp.custom_route("/slack-setup/{token}", methods=["GET", "POST"])
async def slack_setup(request: Request):
    # One-time page to paste the Slack incoming-webhook URL straight into
    # the server (mode-600 file on the data volume) so the secret never
    # passes through chat/logs. Enabled only while SLACK_SETUP_TOKEN is
    # set and setup has not completed; disable by removing the env var.
    expected = os.environ.get("SLACK_SETUP_TOKEN", "")
    if (not expected or SLACK_SETUP_DONE.exists() or not hmac.compare_digest(
            request.path_params.get("token", ""), expected)):
        return PlainTextResponse("not found", status_code=404)
    if request.method == "GET":
        return HTMLResponse(
            "<h1>Slack webhook setup</h1>"
            "<p>Paste the incoming webhook URL for #dot-mailbox "
            "(rizeva). It is stored only on this server.</p>"
            '<form method="post"><input name="url" size="80" '
            'autocomplete="off" placeholder="https://hooks.slack.com/...">'
            '<button type="submit">Save</button></form>')
    form = await request.form()
    url = str(form.get("url", "")).strip()
    if not url.startswith("https://hooks.slack.com/services/"):
        return PlainTextResponse("invalid webhook url", status_code=400)
    SLACK_WEBHOOK_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(SLACK_WEBHOOK_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(url + "\n")
    os.chmod(SLACK_WEBHOOK_FILE, 0o600)
    SLACK_SETUP_DONE.write_text(datetime.now(timezone.utc).isoformat())
    print("slack bridge: webhook configured", flush=True)
    return PlainTextResponse("saved. Setup page now disabled.")

@mcp.custom_route("/slack-token-setup/{token}", methods=["GET", "POST"])
async def slack_token_setup(request: Request):
    # One-time page to paste the Slack bot token (xoxb-...) straight into
    # the server (env file mode 600 on the data volume) so the secret
    # never passes through chat/logs. Enabled only while
    # SLACK_TOKEN_SETUP_TOKEN is set and setup has not completed;
    # disable by removing the env var.
    expected = os.environ.get("SLACK_TOKEN_SETUP_TOKEN", "")
    if (not expected or SLACK_TOKEN_SETUP_DONE.exists()
            or not hmac.compare_digest(
                request.path_params.get("token", ""), expected)):
        return PlainTextResponse("not found", status_code=404)
    if request.method == "GET":
        return HTMLResponse(
            "<h1>Slack bot token setup</h1>"
            "<p>Paste the Slack bot token (xoxb-...) for the mailbox "
            "bridge. It is stored only on this server.</p>"
            '<form method="post"><input name="bot_token" size="80" '
            'type="password" autocomplete="off" '
            'placeholder="xoxb-...">'
            '<button type="submit">Save</button></form>')
    form = await request.form()
    bot_token = str(form.get("bot_token", "")).strip()
    if not bot_token.startswith("xoxb-") or len(bot_token) < 20:
        return PlainTextResponse("invalid bot token", status_code=400)
    SLACK_TOKEN_ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    if SLACK_TOKEN_ENV_FILE.exists():
        lines = [ln for ln in SLACK_TOKEN_ENV_FILE.read_text().splitlines()
                 if ln and not ln.startswith("SLACK_BOT_TOKEN=")]
    lines.append(f"SLACK_BOT_TOKEN={bot_token}")
    fd = os.open(SLACK_TOKEN_ENV_FILE,
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(SLACK_TOKEN_ENV_FILE, 0o600)
    SLACK_TOKEN_SETUP_DONE.write_text(
        datetime.now(timezone.utc).isoformat())
    print("slack bridge: bot token configured", flush=True)
    return PlainTextResponse("saved. Setup page now disabled.")

@mcp.custom_route("/slack-user-token-setup/{token}", methods=["GET", "POST"])
async def slack_user_token_setup(request: Request):
    # One-time page for the Slack USER token (xoxp-..., chat:write only).
    # Bot/webhook messages do not trigger ChatGPT Work event tasks; a
    # message posted as the human user does (proven 2026-12-13). Rizky
    # explicitly approved this route 2026-12-13 10:33 WIB. Stored in the
    # same mode-600 env file, never logged; disable by removing env var.
    expected = os.environ.get("SLACK_USER_TOKEN_SETUP_TOKEN", "")
    if (not expected or SLACK_USER_TOKEN_SETUP_DONE.exists()
            or not hmac.compare_digest(
                request.path_params.get("token", ""), expected)):
        return PlainTextResponse("not found", status_code=404)
    if request.method == "GET":
        return HTMLResponse(
            "<h1>Slack user token setup</h1>"
            "<p>Paste the Slack user token (xoxp-...) for the mailbox "
            "bridge. It is stored only on this server.</p>"
            '<form method="post"><input name="user_token" size="80" '
            'type="password" autocomplete="off" '
            'placeholder="xoxp-...">'
            '<button type="submit">Save</button></form>')
    form = await request.form()
    user_token = str(form.get("user_token", "")).strip()
    if not user_token.startswith("xoxp-") or len(user_token) < 20:
        return PlainTextResponse("invalid user token", status_code=400)
    SLACK_TOKEN_ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    if SLACK_TOKEN_ENV_FILE.exists():
        lines = [ln for ln in SLACK_TOKEN_ENV_FILE.read_text().splitlines()
                 if ln and not ln.startswith("SLACK_USER_TOKEN=")]
    lines.append(f"SLACK_USER_TOKEN={user_token}")
    fd = os.open(SLACK_TOKEN_ENV_FILE,
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(SLACK_TOKEN_ENV_FILE, 0o600)
    SLACK_USER_TOKEN_SETUP_DONE.write_text(
        datetime.now(timezone.utc).isoformat())
    print("slack bridge: user token configured", flush=True)
    return PlainTextResponse("saved. Setup page now disabled.")

@mcp.custom_route("/slack-dot-token-setup/{token}", methods=["GET", "POST"])
async def slack_dot_token_setup(request: Request):
    # One-time page for the Dot Slack app bot token (xoxb-...), Rizky
    # design 2026-12-13: Dot posts to public project channels under its
    # own app identity. Stored mode 600, never logged.
    expected = os.environ.get("SLACK_DOT_TOKEN_SETUP_TOKEN", "")
    if (not expected or SLACK_DOT_TOKEN_SETUP_DONE.exists()
            or not hmac.compare_digest(
                request.path_params.get("token", ""), expected)):
        return PlainTextResponse("not found", status_code=404)
    if request.method == "GET":
        return HTMLResponse(
            "<h1>Dot Slack bot token setup</h1>"
            "<p>Paste the Dot app bot token (xoxb-...). Stored only "
            "on this server.</p>"
            '<form method="post"><input name="dot_token" size="80" '
            'type="password" autocomplete="off" placeholder="xoxb-...">'
            '<button type="submit">Save</button></form>')
    form = await request.form()
    dot_token = str(form.get("dot_token", "")).strip()
    if not dot_token.startswith("xoxb-") or len(dot_token) < 20:
        return PlainTextResponse("invalid bot token", status_code=400)
    SLACK_TOKEN_ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    if SLACK_TOKEN_ENV_FILE.exists():
        lines = [ln for ln in SLACK_TOKEN_ENV_FILE.read_text().splitlines()
                 if ln and not ln.startswith("SLACK_DOT_BOT_TOKEN=")]
    lines.append(f"SLACK_DOT_BOT_TOKEN={dot_token}")
    fd = os.open(SLACK_TOKEN_ENV_FILE,
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(SLACK_TOKEN_ENV_FILE, 0o600)
    SLACK_DOT_TOKEN_SETUP_DONE.write_text(
        datetime.now(timezone.utc).isoformat())
    print("slack bridge: dot bot token configured", flush=True)
    return PlainTextResponse("saved. Setup page now disabled.")

@mcp.tool()
def auth_usage_inventory() -> str:
    """Compat-migration inventory (admin only; scoped principals are
    denied by the principal allowlist): per (mode, principal, outcome)
    count + first/last seen since process start. No secrets. Judge
    compat0/admin0 from a full traffic window; counters reset on
    restart, so check window_seconds before trusting the totals.
    outcome=rejected_disabled rows are known credentials still trying
    a retired transport."""
    return json.dumps({"window": _auth_window(),
                       "rows": _auth_usage_snapshot(),
                       # Include rejected_disabled here (admin-only) so
                       # auth_modes reconcile with auth_outcomes below;
                       # /healthz keeps both rejected-free.
                       "auth_modes": _auth_mode_totals(
                           include_rejected_disabled=True),
                       "auth_outcomes": _auth_outcome_totals(
                           include_rejected_disabled=True)})

@mcp.tool()
def ping() -> str:
    """Health check. Returns pong with server time."""
    return "pong " + datetime.now(timezone.utc).isoformat()

def _identity_assertion(principal) -> dict:
    """Server-derived authenticated identity (issue #12): who the
    presented credential actually authenticated as, never a
    client-declared name. Scope is the principal's own send_to /
    act_as; admin is explicit (principal None, scope None =
    unrestricted legacy admin), so a scoped credential can never be
    mistaken for admin or vice versa. No secrets."""
    if principal is None:
        return {"principal": None, "auth_mode": "admin",
                "send_to": None, "act_as": None}
    return {"principal": principal["name"], "auth_mode": "principal",
            "send_to": sorted(_send_to_for(principal["name"])),
            "act_as": sorted(principal.get("act_as") or set())}

@mcp.tool()
def whoami() -> str:
    """Authenticated identity assertion: the principal this session's
    credential authenticated as (server-derived), its auth_mode
    (principal|admin) and its own send_to/act_as scope. Clients must
    exact-match this against their configured identity before
    dispatch and treat any mismatch as terminal (issue #12)."""
    return json.dumps(_identity_assertion(_current_principal.get()))

def _norm_name(name: str) -> str:
    # Agent names are case-insensitive ('Muse' == 'muse'). Normalizing on
    # both write and read prevents replies from silently disappearing from
    # list_inbox when a sender capitalizes the recipient (2026-12-13 bug:
    # Gemini replies existed on the server but CLI list returned []).
    return name.strip().lower() if isinstance(name, str) else ""

def _effective_sender(principal, sender: str, act_as: str) -> str | None:
    """Server-enforced sender. None = forbidden. Identity-as-is: the
    effective sender is stored exactly; actor stays internal."""
    sender, act_as = _norm_name(sender), _norm_name(act_as)
    if principal is None:  # legacy admin (only when explicitly enabled)
        return act_as or sender
    name = principal["name"]
    if act_as and act_as != name:
        # Server invariant, independent of config: delegation is
        # rizky-only and limited to the fixed persona allowlist.
        if (name != "rizky" or act_as not in ACT_AS_ALLOWLIST
                or act_as not in principal.get("act_as", set())):
            return None
        effective = act_as
    else:
        effective = name
    if sender and sender != effective:
        return None
    return effective

def _legacy_thread_root(parent, by_id):
    seen = {}
    while parent["id"] not in seen:
        seen[parent["id"]] = len(seen)
        ancestor = by_id.get(parent.get("parent_id") or parent.get("in_reply_to"))
        if not ancestor:
            return parent["id"]
        parent = ancestor
    return min(list(seen)[seen[parent["id"]]:])


def _thread_pair(message):
    return tuple(sorted((_norm_name(message.get("sender")), _norm_name(message.get("recipient")))))


class _ByIdView:
    """dict-like by-id access backed by indexed SQLite lookups."""
    def get(self, message_id):
        return _msg_by_id(message_id) if message_id else None

def _insert_txn(conn, msg):
    with conn:
        _insert_row(conn, msg)

def _scope_thread_id(thread_id, pair):
    # Owners of thread_id and of scoped candidates, via indexed queries.
    def owners_of(key):
        with _db_lock:
            rows = _db().execute(
                "SELECT sender, recipient FROM messages"
                " WHERE id=? OR thread_id=?", (key, key)).fetchall()
            arch = _db().execute(
                "SELECT json_extract(payload,'$.sender'),"
                " json_extract(payload,'$.recipient')"
                " FROM messages_archive WHERE id=?"
                " OR json_extract(payload,'$.thread_id')=?",
                (key, key)).fetchall()
        return {tuple(sorted((_norm_name(r[0]), _norm_name(r[1]))))
                for r in list(rows) + list(arch)}
    owners = {thread_id: owners_of(thread_id)}
    if not owners[thread_id] or pair in owners[thread_id]:
        return thread_id
    suffix = hashlib.sha256("|".join(pair).encode()).hexdigest()[:8]
    base = candidate = f"{thread_id}~{suffix}"
    counter = 2
    while True:
        cand_owners = owners_of(candidate)
        if not cand_owners or pair in cand_owners:
            return candidate
        candidate = f"{base}-{counter}"
        counter += 1



@mcp.tool()
def post_message(sender: str, recipient: str, subject: str, body: str,
                 act_as: str = "", command_id: str = "",
                 parent_id: str | None = None,
                 in_reply_to: str | None = None,
                 thread_id: str | None = None,
                 attachment_ids: list | None = None) -> str:
    """Post a message to the mailbox. Sender is enforced server-side
    from the authenticated principal; 'sender' must match it (or be
    empty). Principal rizky may pass act_as=<persona> to send exactly
    as that persona (send-only, persona send_to applies). Optional
    command_id dedupes retries: same id+payload returns the original,
    same id+different payload is a 409 conflict. Optional parent_id
    (alias in_reply_to) links this reply to an existing message.
    Optional thread_id joins a thread for the same participant pair and is
    scoped to that pair if already in use elsewhere. It must resolve to the
    parent's thread if replying. Optional attachment_ids: ready files
    from create_file_upload addressed to this recipient; each file
    attaches to exactly one message. Recipients see attachment
    metadata (file_id/filename/size/sha256) in list/get/ack and fetch
    bytes via create_file_download. Returns message and thread ids."""
    principal = _current_principal.get()
    recipient = _norm_name(recipient)
    command_id = command_id.strip() if isinstance(command_id, str) else ""
    effective = _effective_sender(principal, sender, act_as)
    if effective is None or (principal is not None
                             and recipient not in _send_to_for(effective)):
        return json.dumps({"status": "forbidden", "code": 403})
    actor = principal["name"] if principal else "admin"
    parent_id = (parent_id or "").strip()
    in_reply_to = (in_reply_to or "").strip()
    if parent_id and in_reply_to and parent_id != in_reply_to:
        return json.dumps({"status": "invalid_parent", "code": 400})
    parent_id = parent_id or in_reply_to
    if thread_id is not None:
        if not isinstance(thread_id, str) or not re.fullmatch(
                r"[A-Za-z0-9._:-]{1,64}(?:~[0-9a-f]{8}(?:-[1-9][0-9]*)?)*", thread_id.strip()):
            return json.dumps({"status": "invalid_thread", "code": 400})
        thread_id = thread_id.strip()
    attach_ids = []
    if attachment_ids is not None:
        if (not isinstance(attachment_ids, list)
                or len(attachment_ids) > 10):
            return json.dumps({"status": "invalid_attachment",
                               "code": 400})
        for a in attachment_ids:
            a = a.strip().lower() if isinstance(a, str) else ""
            if not _FILE_ID_RE.fullmatch(a) or a in attach_ids:
                return json.dumps({"status": "invalid_attachment",
                                   "code": 400})
            attach_ids.append(a)
    payload = [effective, recipient, subject, body]
    if parent_id:
        payload.append(parent_id)
    with _db_lock:
        conn = _db()
        pair = tuple(sorted((effective, recipient)))
        resolved_thread = None
        if parent_id:
            parent = _msg_by_id(parent_id)
            # Same error for missing/inaccessible: caller must be a
            # participant of the parent and keep the same pair (either
            # direction), so a guessed id cannot forge a reply link.
            if not parent or _thread_pair(parent) != pair:
                return json.dumps({"status": "invalid_parent", "code": 400})
            resolved_thread = parent.get("thread_id") or _legacy_thread_root(
                parent, _ByIdView())
        if thread_id is not None and thread_id != resolved_thread:
            scoped_thread = _scope_thread_id(thread_id, pair)
            if parent_id and scoped_thread != resolved_thread:
                return json.dumps({"status": "invalid_thread", "code": 400})
            resolved_thread = scoped_thread
        previous = _command_lookup(command_id, actor) if command_id else None
        if previous is not None:
            message_id = previous["id"]
        else:
            message_id = uuid.uuid4().hex[:8]
            while conn.execute(
                    "SELECT 1 FROM messages WHERE id=? OR thread_id=?"
                    " UNION SELECT 1 FROM messages_archive WHERE id=?"
                    " OR json_extract(payload,'$.thread_id')=?",
                    (message_id, message_id, message_id,
                     message_id)).fetchone():
                message_id = uuid.uuid4().hex[:8]
        resolved_thread = resolved_thread or message_id
        hash_parts = [effective, recipient, subject, body, parent_id,
                      resolved_thread]
        if attach_ids:
            hash_parts.append(attach_ids)
        payload_hash = hashlib.sha256(json.dumps(
            hash_parts, ensure_ascii=False).encode()).hexdigest()
        if previous is not None:
            hashes = {payload_hash}
            if thread_id is None and "thread_id" not in previous:
                hashes.add(hashlib.sha256(json.dumps(
                    payload, ensure_ascii=False).encode()).hexdigest())
            if previous.get("_payload_hash") in hashes:
                return json.dumps({"id": message_id, "status": "deduped",
                                   "thread_id": resolved_thread})
            return json.dumps({"status": "conflict", "code": 409, "id": message_id})
        # Actor provenance is stored for every post, independent of
        # command_id/idempotency. Internal only: underscore fields are
        # stripped from the recipient projection in list_inbox, so a
        # delegated message stays identity-as-is for the recipient.
        msg = {"id": message_id, "thread_id": resolved_thread, "sender": effective,
               "recipient": recipient, "subject": subject, "body": body,
               "created_at": datetime.now(timezone.utc).isoformat(),
               "read": False, "_posted_by": actor}
        if parent_id:
            msg["parent_id"] = parent_id
        if command_id:
            msg["command_id"] = command_id
            msg["_payload_hash"] = payload_hash
        if attach_ids:
            # Validate + claim + insert in one transaction under the
            # DB lock: a file attaches to exactly one message, only
            # from its sender to its recipient, only while ready and
            # unexpired. Idempotent command replay returns above,
            # before this claim, so a retry never re-claims.
            now_iso = datetime.now(timezone.utc).isoformat()
            metas = []
            for fid in attach_ids:
                row = conn.execute("SELECT * FROM files WHERE id=?",
                                   (fid,)).fetchone()
                if (not row or row["state"] != "ready"
                        or row["sender"] != effective
                        or row["recipient"] != recipient
                        or row["message_id"] is not None
                        or row["expires_at"] <= now_iso):
                    return json.dumps(
                        {"status": "invalid_attachment", "code": 400})
                metas.append(_file_meta(row))
            msg["attachments"] = metas
            def _insert_with_files():
                with conn:
                    _insert_row(conn, msg)
                    for fid in attach_ids:
                        cur = conn.execute(
                            "UPDATE files SET message_id=? WHERE id=?"
                            " AND state='ready' AND message_id IS NULL"
                            " AND sender=? AND recipient=?"
                            " AND expires_at > ?",
                            (message_id, fid, effective, recipient,
                             now_iso))
                        if cur.rowcount != 1:
                            raise RuntimeError("attachment claim lost")
            try:
                _timed_write(_insert_with_files)
            except RuntimeError:
                return json.dumps({"status": "invalid_attachment",
                                   "code": 400})
        else:
            _timed_write(lambda: _insert_txn(conn, msg))
    try:
        _publish_sse(msg)
    except Exception as exc:
        print(f"sse: publish failed err={type(exc).__name__}", flush=True)
    try:
        _notify_event_subscribers(msg)
    except Exception as exc:
        print(f"mcp-events: notify failed err={type(exc).__name__}",
              flush=True)
    if recipient == "dot":
        threading.Thread(target=_notify_slack, args=(msg,),
                         daemon=True).start()
    return json.dumps({"id": message_id, "status": "posted", "thread_id": resolved_thread})

@mcp.tool()
def command_status(command_id: str) -> str:
    """Status of your own command_id: stored/acked/not_found. 'stored'
    means in the mailbox and not yet acked; it does not claim the
    recipient received or saw it. Other principals' commands are not
    visible."""
    principal = _current_principal.get()
    actor = principal["name"] if principal else "admin"
    command_id = command_id.strip() if isinstance(command_id, str) else ""
    found = _command_lookup(command_id, actor) if command_id else None
    for m in ([found] if found else []):
        if True:
            return json.dumps({
                "id": m["id"], "command_id": command_id,
                "sender": m["sender"], "recipient": m["recipient"],
                "status": "acked" if m.get("read") else "stored",
                "acked_by": m.get("acked_by"),
                "acked_at": m.get("acked_at")})
    return json.dumps({"command_id": command_id, "status": "not_found"})

_R13_OLD_LIMIT = 20
_R13_PREVIEW_CHARS = 4000
_R13_RESPONSE_CAP = 256 * 1024


def _project_message(m: dict, *, body_cap: int = _R13_RESPONSE_CAP) -> dict:
    """Recipient projection: strip internal fields, cap body bytes with
    an explicit truncation flag (never silently cut)."""
    out = {k: v for k, v in m.items() if not k.startswith("_")}
    body = out.get("body") or ""
    raw = body.encode("utf-8", "replace")
    out["body_bytes"] = len(raw)
    if len(raw) > body_cap:
        out["body"] = raw[:body_cap].decode("utf-8", "ignore")
        out["body_truncated"] = True
    return out


def _serialized_len(obj, indent=None) -> int:
    return len(json.dumps(obj, indent=indent).encode("utf-8"))


# Identifier/status fields are never shortened: a truncated id or
# digest is not valid partial metadata (Dot PR45 P2). They survive
# exactly, or the whole entry/field is omitted with an explicit flag.
_PROTECTED_FIELDS = {"id", "file_id", "sha256", "status", "sender",
                     "recipient", "acked_by", "acked_at", "created_at",
                     "read", "body_omitted", "body_bytes"}
# Link/idempotency fields: preserved exactly when sane, dropped whole
# (flagged) when pathologically large, never truncated.
_DROPPABLE_ID_FIELDS = {"command_id", "parent_id", "thread_id"}


def _string_slots(obj, path=(), owner=None):
    """Yield (value, parent, key, field, owner) for every string.
    field is the nearest dict key; owner is the nearest dict, where
    the truncation flag lands even for strings inside lists."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str):
                yield v, obj, k, k, obj
            else:
                yield from _string_slots(v, path + (k,), obj)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, str):
                yield v, obj, i, path[-1] if path else "", owner
            else:
                yield from _string_slots(v, path, owner)


def _flag_truncated(parent, field):
    if isinstance(parent, dict):
        if field == "body":
            parent["body_truncated"] = True
        elif field == "preview":
            parent["preview_truncated"] = True
        elif field == "subject":
            parent["subject_truncated"] = True
        else:
            parent["metadata_truncated"] = True


def _walk_dicts(obj):
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            yield cur
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _shrink_pool(pool, excess, floor):
    per = excess // len(pool) + 16
    for value, parent, key, field, owner in pool:
        keep = max(floor, len(value) - per)
        if keep < len(value):
            parent[key] = value[:keep]
            _flag_truncated(owner, field)


def _fit_serialized(obj, cap: int, indent=None):
    """Shrink obj in place until its JSON serialization fits cap bytes
    absolutely (issue #22: preview-only shrinking let large accepted
    metadata exceed the advertised 256 KiB R13 bound).

    Identity-preserving (Dot PR45 P2): id/file_id/sha256/status and
    envelope fields are never shortened. Order: oversized display
    metadata (>512) first, huge link/idempotency fields dropped whole
    (flagged), then body/preview, then display strings to a 64-char
    floor, then batch-drop nested-list entries (attachments, counted),
    then display strings to zero, then non-essential fields, then a
    minimal-row fallback that keeps a sane id exactly or omits a
    pathological one explicitly. Top-level rows are never dropped.
    Work is bounded: each stage removes the measured excess in bulk,
    so passes stay O(stages), not O(entries)."""
    essential = _PROTECTED_FIELDS | {"subject", "body", "preview",
                                     "message"}
    while True:
        size = _serialized_len(obj, indent)
        if size <= cap:
            return obj
        excess = size - cap
        slots = [t for t in _string_slots(obj) if t[0]]
        display = [t for t in slots if t[3] not in
                   _PROTECTED_FIELDS | _DROPPABLE_ID_FIELDS
                   | {"body", "preview"}]
        big_display = [t for t in display if len(t[0]) > 512]
        if big_display:
            _shrink_pool(big_display, excess, 512)
            continue
        # Huge link/idempotency fields: drop whole, never truncate,
        # and never sacrifice body bytes to keep them.
        dropped = False
        for d in _walk_dicts(obj):
            for k in list(d):
                if k in _DROPPABLE_ID_FIELDS and isinstance(
                        d[k], str) and len(d[k]) > 1024:
                    del d[k]
                    d["metadata_truncated"] = True
                    dropped = True
        if dropped:
            continue
        file_display = [t for t in display
                        if t[3] in ("filename", "content_type")
                        and len(t[0]) > 64]
        if file_display:
            _shrink_pool(file_display, excess, 64)
            continue
        bodies = [t for t in slots if t[3] in ("body", "preview")]
        if bodies:
            _shrink_pool(bodies, excess, 0)
            continue
        mid_display = [t for t in display if len(t[0]) > 64]
        if mid_display:
            _shrink_pool(mid_display, excess, 64)
            continue
        # Batch-drop nested-list tails (attachments…): estimate the
        # per-entry cost once and remove enough entries in one pass.
        trimmed = False
        for d in _walk_dicts(obj):
            for k, v in list(d.items()):
                if isinstance(v, list) and v and v is not obj:
                    per_entry = max(1, _serialized_len(v) // len(v))
                    n_drop = min(len(v), excess // per_entry + 1)
                    del v[len(v) - n_drop:]
                    flag = f"{k}_truncated"
                    cur = d.get(flag)
                    d[flag] = cur + n_drop if isinstance(cur, int) \
                        else n_drop
                    trimmed = True
            if trimmed:
                break
        if trimmed:
            continue
        if display:
            _shrink_pool(display, excess, 0)
            continue
        # Drop non-essential fields, largest first, in one pass until
        # the measured excess is covered.
        candidates = []
        for d in _walk_dicts(obj):
            for k, v in d.items():
                if k not in essential and not k.endswith("_truncated"):
                    candidates.append((_serialized_len(v), d, k))
        if candidates:
            covered = 0
            for vlen, d, k in sorted(candidates, key=lambda t: -t[0]):
                if covered >= excess:
                    break
                if k in d:
                    del d[k]
                    d["metadata_truncated"] = True
                    covered += vlen
            continue
        # Last resort: minimal rows / object. A sane id is preserved
        # exactly; a pathological id is omitted explicitly, never
        # shortened into a plausible-looking identifier.
        def _minimal(row):
            rid = row.get("id") if isinstance(row, dict) else None
            out = {"id": rid, "body_omitted": True,
                   "metadata_truncated": True} \
                if isinstance(rid, str) and len(rid) <= 256 else \
                {"id": None, "id_omitted": True,
                 "body_omitted": True, "metadata_truncated": True}
            status = row.get("status") if isinstance(row, dict) else None
            if isinstance(status, str) and len(status) <= 64:
                out["status"] = status
            return out
        if isinstance(obj, list):
            for i, row in enumerate(obj):
                obj[i] = _minimal(row)
        elif isinstance(obj, dict) and isinstance(
                obj.get("message"), dict):
            # Preserve the ack envelope (exact sane id + status);
            # pathological optional envelope metadata is omitted
            # explicitly, nested message degrades to minimal. An
            # already-committed ack must still say acked/not_found.
            envelope = _minimal(obj)
            envelope.pop("body_omitted", None)
            for k in ("acked_by", "acked_at"):
                v = obj.get(k)
                if isinstance(v, str) and len(v) <= 256:
                    envelope[k] = v
                elif v is not None:
                    envelope["metadata_truncated"] = True
            envelope["message"] = _minimal(obj["message"])
            if _serialized_len(envelope, indent) > cap:
                envelope.pop("message", None)
                envelope["metadata_truncated"] = True
            obj.clear()
            obj.update(envelope)
        elif isinstance(obj, dict):
            keep = _minimal(obj)
            obj.clear()
            obj.update(keep)
        return obj


def _not_found_json(message_id, *, fit: bool) -> str:
    nf = {"id": message_id, "status": "not_found"}
    if fit and _serialized_len(nf) > _R13_RESPONSE_CAP:
        # Pathological caller-supplied id: omit explicitly rather
        # than echo a shortened, plausible-looking identifier.
        nf = {"id": None, "id_omitted": True, "status": "not_found"}
    return json.dumps(nf)



@mcp.tool()
def get_message(message_id: str) -> str:
    """Fetch one full message by id (live or archived). Scoped
    principals may only fetch messages addressed to themselves;
    foreign and nonexistent ids return the same not_found (no
    existence leak). No ack/read side effect. Total serialized response capped at
    256KiB absolutely (body/metadata shrink with explicit
    *_truncated flags) + body_bytes total."""
    principal = _current_principal.get()
    message_id = message_id.strip() if isinstance(message_id, str) else ""
    m = _msg_by_id(message_id) if message_id else None
    if not m or (principal is not None and _norm_name(
            m.get("recipient", "")) != principal["name"]):
        return _not_found_json(message_id, fit=True)
    return json.dumps(_fit_serialized(
        _project_message(m), _R13_RESPONSE_CAP, indent=2), indent=2)


@mcp.tool()
def list_inbox(recipient: str, unread_only: bool = True,
               limit: int | None = None, offset: int = 0,
               include_body: bool | None = None,
               newest_first: bool | None = None,
               sender: str = "",
               include_archive: bool = False) -> str:
    """List mailbox messages addressed to recipient, unread only by
    default. Scoped principals may only read their own inbox.

    R13 old-schema compatibility: a call with NO new params (only
    recipient/unread_only, e.g. a cached connector schema) is safe
    and small even with hundreds unread: newest 20 rows, metadata +
    preview (max 4000 chars), body_omitted=true, body_bytes, total
    response capped at 256KB. Fetch a full body via get_message(id)
    or ack_message(id) (ack returns the message).

    Explicit new-client calls keep prior semantics exactly:
    limit>0 caps rows (max 1000), offset skips, newest_first reverses
    order, include_body=False omits bodies for cheap polling,
    include_body=True returns full bodies, sender filters one
    channel. Legacy contract: the unbounded full list (explicit
    limit=0, unread_only=False) includes archived history; bounded
    pages exclude archive unless include_archive."""
    recipient = _norm_name(recipient)
    principal = _current_principal.get()
    if principal is not None and recipient != principal["name"]:
        return json.dumps({"status": "forbidden", "code": 403})
    old_style = (limit is None and include_body is None
                 and newest_first is None and not offset
                 and not sender and not include_archive)
    if old_style:
        limit, include_body, newest_first = _R13_OLD_LIMIT, True, True
    else:
        limit = 0 if limit is None else limit
        include_body = True if include_body is None else include_body
        newest_first = False if newest_first is None else newest_first
    limit = max(0, min(int(limit or 0), 1000))
    offset = max(0, int(offset or 0))
    order = "DESC" if newest_first else "ASC"
    sender = _norm_name(sender)
    cols = "payload, body" if include_body else "payload"
    sql = (f"SELECT {cols} FROM messages WHERE recipient=?"
           + (" AND read=0" if unread_only else "")
           + (" AND sender=?" if sender else ""))
    params = [recipient] + ([sender] if sender else [])
    legacy_full = (limit == 0 and not unread_only)
    # Archive holds read history only: unread_only must never return
    # it, even with explicit include_archive (Dot R10 P2).
    if not unread_only and (include_archive or legacy_full):
        # Archived rows are read-only history; unread_only excludes them
        # by construction. Payload is full JSON incl body.
        arch_cols = "payload, json_extract(payload,'$.body')" \
            if include_body else "payload"
        # Legacy archive payloads may carry mixed-case names (Muse/Dot);
        # live columns are normalized on insert, archive JSON is not
        # (Gemini R10 P2).
        sql += (f" UNION ALL SELECT {arch_cols} FROM messages_archive"
                " WHERE lower(trim(json_extract(payload,'$.recipient')))=?"
                + (" AND lower(trim(json_extract(payload,'$.sender')))=?"
                   if sender else ""))
        params += [recipient] + ([sender] if sender else [])
        sql = (f"SELECT * FROM ({sql}) ORDER BY"
               f" json_extract(payload,'$.created_at') {order}")
    else:
        sql += f" ORDER BY created_at {order}, rowid {order}"
    if limit:
        sql += " LIMIT ? OFFSET ?"
        params += [limit, offset]
    elif offset:
        sql += " LIMIT -1 OFFSET ?"
        params.append(offset)
    with _db_lock:
        rows = _db().execute(sql, params).fetchall()
    msgs = []
    for r in rows:
        m = {k: v for k, v in _row_msg(r).items()
             if not k.startswith("_")}
        if old_style:
            body = m.pop("body", "") or ""
            if len(m.get("subject") or "") > 500:
                m["subject"] = m["subject"][:500]
                m["subject_truncated"] = True
            m["preview"] = body[:_R13_PREVIEW_CHARS]
            m["body_omitted"] = True
            m["body_bytes"] = len(body.encode("utf-8", "replace"))
            if len(body) > _R13_PREVIEW_CHARS:
                m["preview_truncated"] = True
        elif not include_body:
            m.pop("body", None)
        msgs.append(m)
    if old_style:
        # Absolute total cap (issue #22): metadata, not just previews,
        # shrinks until the serialized response fits; rows are never
        # dropped and every cut is flagged.
        _fit_serialized(msgs, _R13_RESPONSE_CAP, indent=2)
    return json.dumps(msgs, indent=2)

@mcp.tool()
def ack_message(message_id: str) -> str:
    """Mark a message addressed to you as read/acknowledged, recording
    who acked and when. Ack means seen, not acted. R13: the response
    also carries the full message (metadata + body, absolute
    256KiB serialized cap with *_truncated flags) so old-schema clients that cannot call
    get_message can fetch-by-ack after a metadata preview; repeat ack
    is idempotent and returns the same message. Foreign and
    nonexistent ids return the same not_found, no body leak."""
    return _ack_many([message_id], include_message=True)[0]

ACK_BATCH_LIMIT = 500

@mcp.tool()
def ack_messages(message_ids: list | None = None) -> str:
    """Batch ack: mark many messages addressed to you as read in one
    transaction. Returns a JSON list of per-id results (no bodies:
    payload safety; use ack_message/get_message per id for a body).

    Limit contract (issue #28): at most ACK_BATCH_LIMIT (500) ids per
    call. A larger batch is rejected whole with
    {"status": "error", "code": 400, "error": "batch_too_large",
    "limit": 500, "received": N} and NO id is acked -- never a silent
    partial ack of only the first 500. Callers chunk larger sets.
    None/omitted means an empty batch. Over MCP, FastMCP coerces a
    JSON-encoded string (e.g. '["id1"]' or 'null', pre-existing
    behavior) before validation; other non-list arguments are
    rejected by schema validation with a tool error and never reach
    this handler. The isinstance guard below is defense-in-depth for
    direct in-process callers only."""
    if message_ids is not None and not isinstance(message_ids, (list, tuple)):
        return json.dumps({"status": "error", "code": 400,
                           "error": "message_ids_must_be_a_list"})
    ids = [str(i) for i in (message_ids or [])]
    if len(ids) > ACK_BATCH_LIMIT:
        return json.dumps({"status": "error", "code": 400,
                           "error": "batch_too_large",
                           "limit": ACK_BATCH_LIMIT,
                           "received": len(ids)})
    return json.dumps([json.loads(r) for r in _ack_many(ids)], indent=2)

def _pending_ack(message_id, acked_by, acked_at, msg,
                 include_message):
    """Pending ack result: full snapshot only when the caller asked
    for the message; batch ack retains scalar metadata only, so a
    large batch never accumulates every body (Dot PR45 r2 P2)."""
    return ("ack", message_id, acked_by, acked_at,
            dict(msg) if include_message else None)


def _ack_many(message_ids, *, include_message=False):
    principal = _current_principal.get()
    # Snapshots collected under the DB lock; projection, cap-fitting
    # and serialization run after it is released (Dot PR45 P2: bounded
    # response size must also mean bounded lock hold).
    pending = []
    def _do():
        with _db_lock, _db() as conn:
            for message_id in message_ids:
                row = conn.execute(
                    "SELECT payload, body FROM messages WHERE id=?",
                    (message_id,)).fetchone()
                if not row:
                    arch = conn.execute(
                        "SELECT payload FROM messages_archive WHERE id=?",
                        (message_id,)).fetchone()
                    if arch:
                        am = json.loads(arch[0])
                        if (principal is not None and _norm_name(
                                am.get("recipient", ""))
                                != principal["name"]):
                            # Uniform not_found: foreign ids must not
                            # be distinguishable from missing (oracle).
                            pending.append(("nf", message_id))
                        else:
                            pending.append(_pending_ack(
                                message_id, am.get("acked_by"),
                                am.get("acked_at"), am,
                                include_message))
                    else:
                        pending.append(("nf", message_id))
                    continue
                m = _row_msg(row)
                if (principal is not None and _norm_name(
                        m.get("recipient", "")) != principal["name"]):
                    pending.append(("nf", message_id))
                    continue
                if not m.get("read") or not m.get("acked_at") \
                        or not m.get("acked_by"):
                    m["read"] = True
                    m["acked_by"] = m.get("acked_by") or (
                        principal["name"] if principal
                        else _norm_name(m.get("recipient", "")))
                    m["acked_at"] = (m.get("acked_at") or datetime.now(
                        timezone.utc).isoformat())
                    _insert_row(conn, m)
                pending.append(_pending_ack(
                    message_id, m["acked_by"], m["acked_at"], m,
                    include_message))
    _timed_write(_do)
    results = []
    for item in pending:
        if item[0] == "nf":
            results.append(_not_found_json(
                item[1], fit=include_message))
            continue
        _, message_id, acked_by, acked_at, snapshot = item
        res = {"id": message_id, "status": "acked",
               "acked_by": acked_by, "acked_at": acked_at}
        if include_message:
            res["message"] = _project_message(snapshot)
            _fit_serialized(res, _R13_RESPONSE_CAP)
        results.append(json.dumps(res))
    return results

@mcp.tool()
def set_message_status(message_id: str, status: str) -> str:
    """Mark a message addressed to you as acted or done, independently of ACK."""
    if status not in {"acted", "done"}:
        return json.dumps({"id": message_id, "status": "invalid_status", "code": 400})
    principal = _current_principal.get()
    result = {}
    def _do():
        with _db_lock, _db() as conn:
            row = conn.execute(
                "SELECT payload, body FROM messages WHERE id=?",
                (message_id,)).fetchone()
            if not row:
                arch = conn.execute(
                    "SELECT payload FROM messages_archive WHERE id=?",
                    (message_id,)).fetchone()
                if not arch:
                    result.update(id=message_id, status="not_found")
                    return
                am = json.loads(arch[0])
                if principal is not None and _norm_name(am.get("recipient", "")) != principal["name"]:
                    result.update(id=message_id, status="not_found")
                    return
                if am.get("status") != status or not am.get("status_at") or not am.get("status_by"):
                    am.update(status=status, status_by=principal["name"] if principal else "admin",
                              status_at=datetime.now(timezone.utc).isoformat())
                    conn.execute(
                        "UPDATE messages_archive SET payload=? WHERE id=?",
                        (json.dumps(am, ensure_ascii=False), message_id))
                result.update(id=message_id, status=am["status"],
                              status_by=am["status_by"],
                              status_at=am["status_at"])
                return
            m = _row_msg(row)
            if principal is not None and _norm_name(m.get("recipient", "")) != principal["name"]:
                result.update(id=message_id, status="not_found")
                return
            if m.get("status") != status or not m.get("status_at") or not m.get("status_by"):
                m.update(status=status, status_by=principal["name"] if principal else "admin",
                         status_at=datetime.now(timezone.utc).isoformat())
                _insert_row(conn, m)
            result.update(id=message_id, status=m["status"],
                          status_by=m["status_by"], status_at=m["status_at"])
    _timed_write(_do)
    return json.dumps(result)

# --- File attachments (streaming, disk blobs, metadata-only SQLite) ---
# Efficient by design: bytes never pass through MCP/base64/RAM/SQLite.
# Upload/download are plain HTTP streaming endpoints guarded by a
# short-lived per-file bearer token (only its SHA-256 is stored).
# Blobs live in MAILBOX_FILES_DIR (default: <store dir>/files, mode
# 700 dir / 600 files) on the same volume as the store. Foreign,
# missing and expired files are indistinguishable (same 404/not_found)
# on every file surface: no existence oracle.
FILES_DIR = Path(os.environ.get("MAILBOX_FILES_DIR",
                                str(STORE.parent / "files")))
_FILE_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_CONTENT_TYPE_RE = re.compile(r"[\w.+-]{1,64}/[\w.+-]{1,64}\Z")

def _file_env_int(name, default):
    try:
        return max(0, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default

def _file_max_bytes():
    return _file_env_int("MAILBOX_FILE_MAX_BYTES", 100 * 1024 * 1024)

def _file_quota_bytes():
    return _file_env_int("MAILBOX_FILE_QUOTA_BYTES", 1024 * 1024 * 1024)

def _file_max_pending():
    return _file_env_int("MAILBOX_FILE_MAX_PENDING", 20)

def _file_token_ttl():
    return _file_env_int("MAILBOX_FILE_TOKEN_TTL_SECONDS", 900)

def _file_ttl_days():
    return _file_env_int("MAILBOX_FILE_TTL_DAYS", 7)

def _files_dir() -> Path:
    d = Path(FILES_DIR)
    if not d.exists():
        d.mkdir(parents=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d

def _blob_path(file_id: str) -> Path:
    # Server-derived only; file_id format is validated before use.
    return _files_dir() / (file_id + ".bin")

def _tmp_path(file_id: str) -> Path:
    return _files_dir() / (file_id + ".part")

def _sanitize_filename(name) -> str:
    if not isinstance(name, str):
        return ""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(c for c in base if 32 <= ord(c) != 127).replace('"', "").strip()
    base = base.strip(". ")
    if not base:
        return ""
    if len(base) > 180:
        stem, dot, ext = base.rpartition(".")
        base = (stem[:160] + dot + ext[:19]) if dot and ext else base[:180]
    return base

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def _bearer(request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

def _file_meta(row) -> dict:
    return {"file_id": row["id"], "filename": row["filename"],
            "size": row["size"], "sha256": row["sha256"],
            "content_type": row["content_type"]}

def _cleanup_expired_locked(conn, limit=20) -> int:
    """Bounded lazy cleanup of expired pending/ready files. Caller
    holds _db_lock; blob unlinks are single syscalls, no scanning."""
    now = datetime.now(timezone.utc).isoformat()
    rows = conn.execute(
        "SELECT id FROM files WHERE"
        " (state IN ('pending','uploading') AND upload_expires_at < ?)"
        " OR (state='ready' AND expires_at < ?) LIMIT ?",
        (now, now, max(0, min(int(limit or 0), 100)))).fetchall()
    ids = [r[0] for r in rows if _FILE_ID_RE.fullmatch(r[0] or "")]
    if not ids:
        return 0
    with conn:
        conn.executemany("DELETE FROM files WHERE id=?",
                         [(i,) for i in ids])
    for i in ids:
        for p in (_blob_path(i), _tmp_path(i)):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
    return len(ids)

@mcp.tool()
def cleanup_expired_files(limit: int = 20) -> str:
    """Delete up to `limit` (max 100) expired file blobs + metadata.
    Bounded housekeeping; also runs lazily on create_file_upload."""
    with _db_lock:
        n = _cleanup_expired_locked(_db(), limit)
    return json.dumps({"status": "ok", "cleaned": n})

@mcp.tool()
def create_file_upload(recipient: str, filename: str, size: int,
                       sha256: str,
                       content_type: str = "application/octet-stream",
                       sender: str = "", act_as: str = "") -> str:
    """Reserve a streaming file upload to `recipient` (must be in your
    send_to allowlist; sender enforced like post_message). Returns
    file_id, upload_path and a one-time upload_token (15 min): PUT the
    raw bytes to <mailbox origin><upload_path> with header
    'Authorization: Bearer <upload_token>' (e.g. curl -T). Size and
    SHA-256 are verified while streaming; mismatch discards the file.
    Then post_message(..., attachment_ids=[file_id]). Bytes never go
    through MCP."""
    principal = _current_principal.get()
    recipient = _norm_name(recipient)
    effective = _effective_sender(principal, sender, act_as)
    if effective is None or not effective or (principal is not None
            and recipient not in _send_to_for(effective)):
        return json.dumps({"status": "forbidden", "code": 403})
    clean = _sanitize_filename(filename)
    sha = sha256.strip().lower() if isinstance(sha256, str) else ""
    try:
        size = int(size)
    except (TypeError, ValueError):
        size = -1
    if not clean or not _SHA256_RE.fullmatch(sha) or size < 0:
        return json.dumps({"status": "invalid_file", "code": 400})
    if size > _file_max_bytes():
        return json.dumps({"status": "too_large", "code": 413,
                           "max_bytes": _file_max_bytes()})
    ctype = content_type.strip().lower() \
        if isinstance(content_type, str) else ""
    if not _CONTENT_TYPE_RE.fullmatch(ctype):
        ctype = "application/octet-stream"
    now = datetime.now(timezone.utc)
    token = secrets.token_urlsafe(32)
    file_id = uuid.uuid4().hex
    with _db_lock:
        conn = _db()
        _cleanup_expired_locked(conn, 20)
        used, pending = conn.execute(
            "SELECT COALESCE(SUM(size),0),"
            " COALESCE(SUM(state IN ('pending','uploading')),0)"
            " FROM files WHERE sender=? AND state IN"
            " ('pending','uploading','ready') AND expires_at > ?",
            (effective, now.isoformat())).fetchone()
        if pending >= _file_max_pending():
            return json.dumps({"status": "too_many_pending",
                               "code": 429})
        if used + size > _file_quota_bytes():
            return json.dumps({"status": "quota_exceeded", "code": 413,
                               "quota_bytes": _file_quota_bytes()})
        # Global bound: bytes reserved by pending/uploading files are
        # not on disk yet, so per-sender quota alone lets N senders
        # over-reserve the volume. Bound total reservations by the
        # free space observed inside the same lock (replicas=1).
        reserved = conn.execute(
            "SELECT COALESCE(SUM(size),0) FROM files"
            " WHERE state IN ('pending','uploading')"
            " AND upload_expires_at > ?",
            (now.isoformat(),)).fetchone()[0]
        try:
            free = shutil.disk_usage(_files_dir()).free
        except OSError:
            free = 0
        if reserved + size + 16 * 1024 * 1024 > free:
            return json.dumps({"status": "insufficient_storage",
                               "code": 507})
        expires = now + timedelta(seconds=_file_token_ttl())
        with conn:
            conn.execute(
                "INSERT INTO files(id,sender,recipient,filename,size,"
                "sha256,content_type,state,message_id,upload_token_hash,"
                "upload_expires_at,created_at,expires_at)"
                " VALUES(?,?,?,?,?,?,?,'pending',NULL,?,?,?,?)",
                (file_id, effective, recipient, clean, size, sha, ctype,
                 _token_hash(token), expires.isoformat(),
                 now.isoformat(),
                 (now + timedelta(days=_file_ttl_days())).isoformat()))
    return json.dumps({
        "status": "pending", "file_id": file_id,
        "upload_path": f"/files/upload/{file_id}",
        "upload_token": token, "expires_at": expires.isoformat(),
        "max_bytes": _file_max_bytes(), "filename": clean,
        "size": size, "sha256": sha})

@mcp.tool()
def create_file_download(file_id: str) -> str:
    """Mint a short-lived (15 min) download token for a ready file
    addressed to you. Returns download_path + download_token: GET
    <mailbox origin><download_path> with 'Authorization: Bearer
    <download_token>', then verify sha256. Foreign, missing and
    expired files return the same not_found. A new token invalidates
    the previous one; the token is reusable until expiry (range /
    retry safe)."""
    principal = _current_principal.get()
    fid = file_id.strip().lower() if isinstance(file_id, str) else ""
    not_found = json.dumps({"file_id": fid, "status": "not_found"})
    if not _FILE_ID_RE.fullmatch(fid):
        return not_found
    now = datetime.now(timezone.utc)
    token = secrets.token_urlsafe(32)
    expires = now + timedelta(seconds=_file_token_ttl())
    with _db_lock:
        conn = _db()
        row = conn.execute("SELECT * FROM files WHERE id=?",
                           (fid,)).fetchone()
        if (not row or row["state"] != "ready"
                or row["expires_at"] <= now.isoformat()
                or (principal is not None
                    and row["recipient"] != principal["name"])):
            return not_found
        with conn:
            conn.execute(
                "UPDATE files SET download_token_hash=?,"
                " download_expires_at=? WHERE id=? AND state='ready'",
                (_token_hash(token), expires.isoformat(), fid))
    out = _file_meta(row)
    out.update(status="ready",
               download_path=f"/files/download/{fid}",
               download_token=token, expires_at=expires.isoformat())
    return json.dumps(out)

def _file_row(file_id):
    with _db_lock:
        return _db().execute("SELECT * FROM files WHERE id=?",
                             (file_id,)).fetchone()

def _not_found():
    return JSONResponse({"error": "not_found"}, status_code=404)

def _reset_upload_pending(fid):
    with _db_lock:
        conn = _db()
        conn.execute(
            "UPDATE files SET state='pending' WHERE id=?"
            " AND state='uploading'", (fid,))
        conn.commit()

@mcp.custom_route("/files/upload/{file_id}", methods=["PUT"])
async def file_upload(request: Request):
    """Streaming PUT: chunks go straight to a temp file on the blob
    volume with incremental SHA-256; the DB lock is never held while
    streaming. Exactly one successful upload per reservation."""
    fid = request.path_params.get("file_id", "").lower()
    token = _bearer(request)
    if not _FILE_ID_RE.fullmatch(fid) or not token:
        return _not_found()
    now = datetime.now(timezone.utc).isoformat()
    with _db_lock:
        conn = _db()
        cur = conn.execute(
            "UPDATE files SET state='uploading' WHERE id=?"
            " AND state='pending' AND upload_token_hash=?"
            " AND upload_expires_at > ?",
            (fid, _token_hash(token), now))
        conn.commit()
        if cur.rowcount != 1:
            return _not_found()
        row = conn.execute("SELECT * FROM files WHERE id=?",
                           (fid,)).fetchone()
    declared, want_sha = row["size"], row["sha256"]
    tmp = _tmp_path(fid)
    total, digest, ok = 0, hashlib.sha256(), False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    except OSError:
        _reset_upload_pending(fid)
        return JSONResponse({"error": "upload_interrupted"},
                            status_code=400)
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > declared:
                break
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                view = view[os.write(fd, view):]
        ok = (total == declared and digest.hexdigest() == want_sha)
        if ok:
            await asyncio.to_thread(os.fsync, fd)
    except BaseException as exc:
        # Disconnect / stream error / cancellation: reservation
        # survives until expiry so the sender can retry with the
        # same token; temp bytes are dropped and the fd is closed.
        # CancelledError is BaseException (Gemini PR2 84: fd leak +
        # .part left + state stuck 'uploading'); clean up, then
        # re-raise cancellation, never swallow it as a 400.
        try:
            os.close(fd)
        except OSError:
            pass
        tmp.unlink(missing_ok=True)
        _reset_upload_pending(fid)
        if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)):
            raise
        return JSONResponse({"error": "upload_interrupted"},
                            status_code=400)
    os.close(fd)
    if not ok:
        # Size/SHA mismatch or oversize: token consumed, file discarded.
        tmp.unlink(missing_ok=True)
        with _db_lock:
            conn = _db()
            conn.execute("DELETE FROM files WHERE id=?"
                         " AND state='uploading'", (fid,))
            conn.commit()
        return JSONResponse({"error": "size_or_sha256_mismatch"},
                            status_code=422)
    os.replace(tmp, _blob_path(fid))
    try:
        os.chmod(_blob_path(fid), 0o600)
        dir_fd = os.open(_files_dir(), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    ready_expires = (datetime.now(timezone.utc)
                     + timedelta(days=_file_ttl_days())).isoformat()
    with _db_lock:
        conn = _db()
        cur = conn.execute(
            "UPDATE files SET state='ready', upload_token_hash=NULL,"
            " expires_at=? WHERE id=? AND state='uploading'",
            (ready_expires, fid))
        conn.commit()
        if cur.rowcount != 1:
            _blob_path(fid).unlink(missing_ok=True)
            return _not_found()
        row = conn.execute("SELECT * FROM files WHERE id=?",
                           (fid,)).fetchone()
    out = _file_meta(row)
    out.update(status="ready", expires_at=ready_expires)
    return JSONResponse(out)

@mcp.custom_route("/files/download/{file_id}", methods=["GET"])
async def file_download(request: Request):
    """Streaming GET via FileResponse (sendfile + Range). Forced
    attachment download, nosniff; foreign/missing/expired/wrong-token
    are the same 404."""
    fid = request.path_params.get("file_id", "").lower()
    token = _bearer(request)
    if not _FILE_ID_RE.fullmatch(fid) or not token:
        return _not_found()
    row = _file_row(fid)
    now = datetime.now(timezone.utc).isoformat()
    if (not row or row["state"] != "ready"
            or not row["download_token_hash"]
            or not hmac.compare_digest(row["download_token_hash"],
                                       _token_hash(token))
            or (row["download_expires_at"] or "") <= now
            or row["expires_at"] <= now
            or not _blob_path(fid).is_file()):
        return _not_found()
    return FileResponse(
        _blob_path(fid), media_type="application/octet-stream",
        filename=row["filename"],
        headers={"X-Content-Type-Options": "nosniff",
                 "Cache-Control": "no-store",
                 "X-Mailbox-Sha256": row["sha256"]})

# --- Slack MCP bridge (rizeva, bot identity only) ---
# Any agent with the MCP URL (secret path = API key) can post/read Slack
# without a signed-in session. Bot token only: posts appear as the
# muse-mailbox app (or customized username/icon), never as Rizky, and do
# not trigger Dot (Dot triggers on human-authored [REVIEW]/[OPINI]).
def _slack_bot_token() -> str:
    if SLACK_TOKEN_ENV_FILE.exists():
        for line in SLACK_TOKEN_ENV_FILE.read_text().splitlines():
            if line.startswith("SLACK_BOT_TOKEN="):
                return line.split("=", 1)[1].strip()
    return ""

def _slack_api(method: str, payload: dict | None = None,
               params: dict | None = None) -> dict:
    import urllib.parse
    token = _slack_bot_token()
    if not token:
        return {"ok": False, "error": "slack bot token not configured"}
    url = "https://slack.com/api/" + method
    headers = {"Authorization": "Bearer " + token}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    elif params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)

@mcp.tool()
def slack_list_channels() -> str:
    """List Slack channels (rizeva workspace) the bot can see: id + name.
    Use the id for slack_post / slack_read."""
    d = _slack_api("conversations.list",
                   params={"types": "public_channel,private_channel",
                           "limit": 200})
    if not d.get("ok"):
        return json.dumps(d)
    return json.dumps([{"id": c["id"], "name": c["name"],
                        "is_private": c.get("is_private", False),
                        "is_member": c.get("is_member", False)}
                       for c in d.get("channels", [])], indent=2)

@mcp.tool()
def slack_post(channel: str, text: str, thread_ts: str = "",
               username: str = "", icon_emoji: str = "") -> str:
    """Post to a Slack channel as the bot app (rizeva). channel = channel
    id from slack_list_channels. Optional thread_ts replies in a thread;
    username/icon_emoji customize the displayed agent identity (e.g.
    username='Gemini', icon_emoji=':sparkles:'). Returns ok + ts."""
    payload = {"channel": channel, "text": text}
    if thread_ts: payload["thread_ts"] = thread_ts
    if username: payload["username"] = username
    if icon_emoji: payload["icon_emoji"] = icon_emoji
    d = _slack_api("chat.postMessage", payload=payload)
    return json.dumps({"ok": d.get("ok"), "channel": d.get("channel"),
                       "ts": d.get("ts"), "error": d.get("error")})

@mcp.tool()
def slack_read(channel: str, thread_ts: str = "", limit: int = 20) -> str:
    """Read Slack messages: thread replies if thread_ts given, else recent
    channel history. Returns ts, user/username, text per message."""
    if thread_ts:
        d = _slack_api("conversations.replies",
                       params={"channel": channel, "ts": thread_ts,
                               "limit": limit})
    else:
        d = _slack_api("conversations.history",
                       params={"channel": channel, "limit": limit})
    if not d.get("ok"):
        return json.dumps(d)
    return json.dumps([{"ts": m["ts"],
                        "user": m.get("username") or m.get("user"),
                        "text": m.get("text", "")}
                       for m in d.get("messages", [])], indent=2)


def _principal_allows(principal: dict, rpc) -> bool:
    """Fail-closed scope check for a scoped principal's JSON-RPC call."""
    if not isinstance(rpc, dict):
        return False
    method = rpc.get("method", "")
    params = rpc.get("params") or {}
    name = principal["name"]
    if method in ("initialize", "notifications/initialized", "ping",
                  "tools/list", "events/list"):
        return True
    if method in ("events/subscribe", "events/unsubscribe"):
        args = params.get("arguments") or {}
        return _norm_name(args.get("recipient", "")) == name
    if method != "tools/call":
        return False
    tool = params.get("name", "")
    args = params.get("arguments") or {}
    if tool in ("ping", "whoami"):
        return True  # whoami only reveals the caller's own identity
    if tool == "list_inbox":
        return _norm_name(args.get("recipient", "")) == name
    if tool == "post_message":
        effective = _effective_sender(
            principal, args.get("sender", ""), args.get("act_as", ""))
        return (effective is not None
                and _norm_name(args.get("recipient", ""))
                in _send_to_for(effective))
    if tool == "create_file_upload":
        effective = _effective_sender(
            principal, args.get("sender", ""), args.get("act_as", ""))
        return (effective is not None
                and _norm_name(args.get("recipient", ""))
                in _send_to_for(effective))
    if tool in ("create_file_download", "cleanup_expired_files"):
        return True  # tools enforce per-file ownership, oracle-free
    if tool == "command_status":
        return True  # tool itself restricts to own commands
    if tool in ("ack_message", "ack_messages", "set_message_status",
                "get_message"):
        # Let the tool enforce per-id ownership: it returns uniform
        # not_found per id for foreign and missing alike (bridge ack
        # contract maps that to 404). Rejecting here turned missing/foreign
        # ids into a transport 403, poisoning bridge ack_states with
        # unknown 502/409 (Gemini R9 P2). No data leaks: the tool
        # never mutates or reveals foreign messages.
        return True
    return False  # slack_* and unknown tools: denied for scoped principals

class _EventsMiddleware:
    """ASGI wrapper: bearer gate (as before) + MCP Events interception.
    Only POSTs to the MCP path are inspected; initialize responses get
    capabilities.events injected (JSON or SSE framing); events/* methods
    are answered here; everything else passes through byte-identical."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path, method = scope["path"], scope["method"]
        headers = {k.decode().lower(): v.decode()
                   for k, v in scope.get("headers", [])}
        # SSE stream: /<secret>/events/stream (additive; MCP untouched)
        _seg = path.strip("/").split("/")
        if _seg[-2:] == ["events", "stream"] and len(_seg) in (2, 3):
            return await _handle_sse(scope, receive, send, headers)
        principal = None
        auth_mode = None
        if SECRET_PATH_COMPAT:
            principal = PRINCIPAL_PATHS.get(path)
            if principal is not None:
                auth_mode = "secret_path_principal"
        elif path in PRINCIPAL_PATHS:
            # Known principal still on the retired secret path: count
            # the straggler, change nothing about the response.
            _note_auth_usage("secret_path_principal",
                             PRINCIPAL_PATHS[path]["name"],
                             outcome="rejected_disabled")
        if principal is None and path in ("/mcp", MCP_PATH):
            auth = headers.get("authorization", "")
            presented = auth[7:] if auth.lower().startswith("bearer ") \
                else ""
            if presented:
                for cand in PRINCIPAL_PATHS.values():
                    if hmac.compare_digest(presented, cand["secret"]):
                        principal = cand
                        auth_mode = "bearer_principal"
                        break
                if principal is None and not (
                        ADMIN_ENABLED and TOKEN
                        and hmac.compare_digest(presented, TOKEN)):
                    if TOKEN and hmac.compare_digest(presented, TOKEN):
                        _note_auth_usage("bearer_admin", "admin",
                                         outcome="rejected_disabled")
                    elif SECRET and path == MCP_PATH and not ADMIN_ENABLED:
                        # Known admin secret path + stale/unknown bearer:
                        # the bearer itself is unknown (never counted),
                        # but the legacy-path straggler must stay visible.
                        # This 401 used to return before the admin_path
                        # accounting below, hiding it (Astra P2). Response
                        # unchanged; one count per request (a known TOKEN
                        # bearer counts as bearer_admin above instead).
                        _note_auth_usage("admin_path", "admin",
                                         outcome="rejected_disabled")
                    return await JSONResponse(
                        {"error": "unauthorized"}, status_code=401)(
                            scope, receive, send)
                if principal is None:
                    auth_mode = "bearer_admin"
        if principal or auth_mode == "bearer_admin":
            # Bearer-admin on plain /mcp is the admin migration target
            # (off the secret path); without this rewrite it fell into
            # the unauthenticated-/mcp 401 below despite valid TOKEN.
            scope = dict(scope, path=MCP_PATH,
                         raw_path=MCP_PATH.encode())
            path = MCP_PATH
        elif path == MCP_PATH and not ADMIN_ENABLED:
            # Keep the 403 even when MCP_PATH aliases /mcp, but only
            # count a straggler if an admin secret path was configured.
            if SECRET:
                _note_auth_usage("admin_path", "admin",
                                 outcome="rejected_disabled")
            return await JSONResponse(
                {"error": "forbidden"}, status_code=403)(
                    scope, receive, send)
        elif path == "/mcp" and PRINCIPAL_PATHS:
            return await JSONResponse(
                {"error": "unauthorized"}, status_code=401)(
                    scope, receive, send)
        if auth_mode is None and path == MCP_PATH and ADMIN_ENABLED:
            auth_mode = "admin_path"
        _principal_token = _current_principal.set(principal)
        try:
            if (path not in PUBLIC_PATHS and TOKEN and not principal
                    and not path.startswith(
                        ("/files/upload/", "/files/download/"))):
                auth = headers.get("authorization", "")
                presented = auth[7:] if auth.lower().startswith("bearer ") \
                    else headers.get("x-api-key", "")
                if (presented and not hmac.compare_digest(presented, TOKEN)) \
                        or (TOKEN_REQUIRED and not presented):
                    return await JSONResponse(
                        {"error": "unauthorized"}, status_code=401)(
                            scope, receive, send)
            if auth_mode is not None:
                _note_auth_usage(
                    auth_mode,
                    principal["name"] if principal else "admin")
            if method != "POST" or path != MCP_PATH:
                return await self.app(scope, receive, send)
            body = b""
            while True:
                message = await receive()
                if message["type"] == "http.request":
                    body += message.get("body", b"")
                    if not message.get("more_body"):
                        break
                elif message["type"] == "http.disconnect":
                    return
            try:
                rpc = json.loads(body)
            except ValueError:
                rpc = None
            rpc_method = rpc.get("method") if isinstance(rpc, dict) else None
            if principal and not _principal_allows(principal, rpc):
                payload = {"jsonrpc": "2.0",
                           "id": rpc.get("id") if isinstance(rpc, dict) else None,
                           "error": {"code": -32003,
                                     "message": "forbidden for this principal"}}
                return await JSONResponse(payload, status_code=403)(
                    scope, receive, send)
            if auth_mode is not None and isinstance(rpc_method, str):
                # Subset of "authenticated": parseable RPC that passed
                # principal authorization (tool result may still error).
                _note_auth_usage(
                    auth_mode,
                    principal["name"] if principal else "admin",
                    outcome="authorized_rpc")
            if rpc_method in ("events/list", "events/subscribe",
                              "events/unsubscribe"):
                try:
                    result = await _handle_events_method(
                        rpc_method, rpc.get("params") or {})
                    payload = {"jsonrpc": "2.0", "id": rpc.get("id"),
                               "result": result}
                except _RpcError as exc:
                    error = {"code": exc.code, "message": exc.message}
                    if exc.data:
                        error["data"] = exc.data
                    payload = {"jsonrpc": "2.0", "id": rpc.get("id"),
                               "error": error}
                return await JSONResponse(payload)(scope, receive, send)

            replayed = False
            async def replay_receive():
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body,
                            "more_body": False}
                return await receive()

            if rpc_method != "initialize":
                return await self.app(scope, replay_receive, send)
            # Buffer the (small, finite) initialize response and inject the
            # events capability into its JSON or SSE payload.
            start, chunks = None, []
            async def capture_send(message):
                nonlocal start
                if message["type"] == "http.response.start":
                    start = message
                elif message["type"] == "http.response.body":
                    chunks.append(message.get("body", b""))
            await self.app(scope, replay_receive, capture_send)
            raw = b"".join(chunks)
            new_raw = self._inject_events_capability(raw)
            headers = [(k, v) for k, v in start.get("headers", [])
                       if k.lower() != b"content-length"]
            headers.append((b"content-length", str(len(new_raw)).encode()))
            await send({"type": "http.response.start",
                        "status": start["status"], "headers": headers})
            await send({"type": "http.response.body", "body": new_raw})

        finally:
            _current_principal.reset(_principal_token)

    @staticmethod
    def _inject_events_capability(raw: bytes) -> bytes:
        def inject(obj):
            result = obj.get("result") if isinstance(obj, dict) else None
            if isinstance(result, dict):
                result.setdefault("capabilities", {})["events"] = {}
            return obj
        try:
            return json.dumps(inject(json.loads(raw))).encode()
        except ValueError:
            pass
        out = []
        for line in raw.decode(errors="replace").splitlines():
            if line.startswith("data:"):
                try:
                    line = "data: " + json.dumps(
                        inject(json.loads(line[5:].strip())))
                except ValueError:
                    pass
            out.append(line)
        text = "\r\n".join(out)
        if raw.endswith(b"\n"):
            text += "\r\n"
        return text.encode()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(_EventsMiddleware(mcp.streamable_http_app()),
                host="0.0.0.0", port=PORT, access_log=False)
