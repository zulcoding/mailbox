#!/usr/bin/env python3
"""Mailbox Grup Live bridge API (server-side, stdlib only).

Sits between the `mailbox-grup-live` Space and the mailbox MCP so the
Space never sees the mailbox secret/principal. The bridge holds:
  - the mailbox secret path (env or mode-600 file), and
  - an operator token the Space must present (constant-time compared).
Neither value is ever logged, returned, or put in an audit line.

Endpoints (JSON):
  GET  /health                      -> {ok, service, version}   (no auth)
  GET  /messages?channel=&unread=&limit=
  POST /messages {recipient, subject?, body}   (sender forced: muse)
  POST /messages/<id>/ack           (idempotent)

Deploy/publish is a separate Rizky gate; see RUNBOOK.md. Default bind is
loopback only — put a TLS reverse proxy in front, never expose directly.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
import sys
import threading
import traceback
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1"
SENDER = "muse"
RECIPIENT_ALLOWLIST = frozenset(
    {"dot", "gemini", "mia", "varza", "mas", "rizevarza", "nay", "rizky"})
# Upstream principal names the scoped muse credential may be allowed to
# send to: the bridge recipients plus the server roster's default muse
# destinations (server DEFAULT_SEND_TO). Anything else in whoami send_to
# (wildcards included) means the credential is scoped wider than this
# bridge and startup must refuse (issue #14).
UPSTREAM_SEND_TO_ALLOWLIST = RECIPIENT_ALLOWLIST | {"mia-mia", "muse-anak"}
CHANNELS = frozenset({"umum"}) | RECIPIENT_ALLOWLIST
MAX_BODY_CHARS = 8000
MAX_SUBJECT_CHARS = 200
MAX_REQUEST_BYTES = 64 * 1024
MSG_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MAX_SENT_JOURNAL = 500
MAX_IDEMPOTENCY_RECORDS = 500
MAX_ACKED_RECORDS = 2000


class JournalError(Exception):
    """Journal unavailable/invalid; fail closed before any upstream call."""


class IdempotencyConflict(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class UpstreamUnknown(Exception):
    """Upstream call may have committed; never blindly re-dispatch."""

    def __init__(self, code: str = "upstream_unknown"):
        super().__init__(code)
        self.code = code


class JournalPersistFailed(Exception):
    """Upstream committed but the local receipt could not be persisted."""

    def __init__(self, entry: dict):
        super().__init__("journal_persist_failed")
        self.entry = entry


def _read_secret_file(path: str, what: str) -> str:
    p = Path(path)
    info = p.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise SystemExit(f"{what} file must be a regular file, not a symlink")
    if info.st_uid not in (os.geteuid(), 0):
        raise SystemExit(f"{what} file has an untrusted owner")
    mode = info.st_mode & 0o777
    if mode & 0o077:
        raise SystemExit(
            f"{what} file must be mode 600 (got {mode:o}); refusing to start")
    value = p.read_text().strip()
    if not value:
        raise SystemExit(f"{what} file is empty; refusing to start")
    return value


def _secret_from_env_or_file(env_name: str, file_env_name: str, what: str,
                             required: bool = True) -> str:
    value = os.environ.get(env_name, "").strip()
    if value:
        return value
    path = os.environ.get(file_env_name, "").strip()
    if path:
        return _read_secret_file(path, what)
    if required:
        raise SystemExit(
            f"{what} not configured: set {env_name} or {file_env_name} "
            "(mode-600 file); refusing to start")
    return ""


def _empty_journal():
    raise SystemExit(
        "MAILBOX_BRIDGE_JOURNAL is set but empty; durable dedupe would "
        "be silently disabled, refusing to start")


class Config:
    def __init__(self, operator_token: str, cors_origins=(),
                 journal_path: str | None = None,
                 rate_all_per_min: int = 120,
                 rate_write_per_min: int = 20,
                 trust_proxy: bool = False,
                 cache_ttl_seconds: float = 10.0):
        if len(operator_token) < 24:
            raise SystemExit(
                "operator token too short (<24 chars); refusing to start")
        self.operator_token = operator_token
        # Exact origins only; empty = no CORS headers at all (fail closed).
        # Validate at startup so a wildcard/path/typo can never deploy.
        validated = set()
        for raw in cors_origins:
            origin = str(raw).strip().rstrip("/")
            if not origin:
                continue
            parsed = urllib.parse.urlparse(origin)
            try:
                _port = parsed.port
            except ValueError:
                _port = -1
            if (parsed.scheme not in ("https", "http")
                    or not parsed.hostname or "*" in origin
                    or parsed.username or parsed.password
                    or parsed.path not in ("", "/")
                    or parsed.query or parsed.fragment or _port == -1
                    or (parsed.scheme == "http" and parsed.hostname
                        not in ("127.0.0.1", "localhost"))):
                raise SystemExit(
                    "invalid CORS origin (exact https origin required, "
                    "http only for localhost); refusing to start")
            validated.add(f"{parsed.scheme}://{parsed.netloc.lower()}")
        self.cors_origins = frozenset(validated)
        if journal_path is not None and not str(journal_path).strip():
            raise SystemExit(
                "journal path is empty; durable dedupe would be silently "
                "disabled, refusing to start")
        self.journal_path = Path(journal_path) if journal_path else None
        self.rate_all_per_min = rate_all_per_min
        self.rate_write_per_min = rate_write_per_min
        self.trust_proxy = trust_proxy
        # list_inbox is a bounded newest-300 indexed page (SQLite store);
        # a short TTL cache keeps Space polling off the upstream.
        self.cache_ttl_seconds = cache_ttl_seconds

    @classmethod
    def from_env(cls) -> "Config":
        token = _secret_from_env_or_file(
            "MAILBOX_BRIDGE_OPERATOR_TOKEN",
            "MAILBOX_BRIDGE_OPERATOR_TOKEN_FILE", "operator token")
        origins = [o.strip() for o in
                   os.environ.get("MAILBOX_BRIDGE_CORS_ORIGINS", "").split(",")]
        return cls(
            operator_token=token,
            cors_origins=[o for o in origins if o],
            journal_path=os.environ.get(
                "MAILBOX_BRIDGE_JOURNAL",
                str(Path.home() / ".local/state/mailbox-bridge"
                    / "bridge-journal.json")).strip() or _empty_journal(),
            rate_all_per_min=int(os.environ.get(
                "MAILBOX_BRIDGE_RATE_ALL_PER_MIN", "120")),
            rate_write_per_min=int(os.environ.get(
                "MAILBOX_BRIDGE_RATE_WRITE_PER_MIN", "20")),
            trust_proxy=os.environ.get(
                "MAILBOX_BRIDGE_TRUST_PROXY", "") == "1",
            cache_ttl_seconds=float(os.environ.get(
                "MAILBOX_BRIDGE_CACHE_TTL", "10")),
        )


class _SecretRedactFilter(logging.Filter):
    """Redact the mailbox secret (and any /<segment>/mcp URL path) from
    every log record. The MCP SDK can log the full secret-bearing URL on
    transport errors (Sol R2 P1); catching the exception is too late."""

    _URL_RE = re.compile(r"(https?://[^/\s'\"]+/)[^/\s'\"]+(/mcp)")

    def __init__(self, secret: str):
        super().__init__()
        self._secret = secret

    def _clean(self, value):
        if isinstance(value, str):
            if self._secret:
                value = value.replace(self._secret, "REDACTED")
            return self._URL_RE.sub(r"\1REDACTED\2", value)
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        # URL/exception objects (httpx.URL etc.) render via str() in the
        # formatter; clean their text form if it carries the secret.
        text = str(value)
        if (self._secret and self._secret in text) or \
                self._URL_RE.search(text):
            return self._clean(text)
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._clean(
            record.msg if isinstance(record.msg, str) else str(record.msg))
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: self._clean(v)
                               for k, v in record.args.items()}
            else:
                record.args = tuple(self._clean(a) for a in record.args)
        # Formatters render exc_info AFTER filters run; pre-render and
        # redact the traceback here, then drop exc_info so no handler
        # can re-render the raw secret-bearing exception.
        if record.exc_info:
            record.exc_text = self._clean("".join(
                traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = self._clean(record.exc_text)
        if getattr(record, "stack_info", None):
            record.stack_info = self._clean(record.stack_info)
        return True


def _install_secret_log_redaction(secret: str) -> None:
    filt = _SecretRedactFilter(secret)
    root = logging.getLogger()
    # Python's fallback lastResort handler is unfiltered; guarantee a
    # filtered root handler exists and filter lastResort too, so SDK
    # child-logger records cannot reach stderr unredacted.
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(
            "%(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
    if logging.lastResort is not None:
        logging.lastResort.addFilter(filt)
    loggers = [root] + [logging.getLogger(name) for name in
                        ("mcp", "httpx", "httpcore", "uvicorn")]
    # Also every already-created logger/handler (SDK may have created
    # child loggers before backend init).
    for existing in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(existing, logging.Logger):
            loggers.append(existing)
    seen_handlers = set()
    for logger in loggers:
        logger.addFilter(filt)
        for handler in logger.handlers:
            if id(handler) not in seen_handlers:
                handler.addFilter(filt)
                seen_handlers.add(id(handler))


class McpMailboxBackend:
    """Real backend: mailbox MCP over streamable HTTP.

    Secret path comes from env or a mode-600 file and is only ever used to
    build the request URL in memory. Reads retry once; post/ack never
    auto-retry (a timed-out post may already have committed server-side).
    """

    def __init__(self):
        self.base_url = os.environ.get(
            "MAILBOX_BASE_URL", "https://mailbox.halotec.my.id").rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        allow_http_local = os.environ.get(
            "MAILBOX_ALLOW_HTTP_LOCAL", "") == "1"
        if parsed.scheme != "https" and not (
                allow_http_local and parsed.hostname in ("127.0.0.1", "localhost")):
            raise SystemExit("MAILBOX_BASE_URL must be https; refusing to start")
        self._secret = _secret_from_env_or_file(
            "MAILBOX_PATH_SECRET", "MAILBOX_SECRET_FILE", "mailbox secret")
        if len(self._secret) < 16:
            raise SystemExit("mailbox secret too short; refusing to start")
        _install_secret_log_redaction(self._secret)
        self.timeout = float(os.environ.get("MAILBOX_BRIDGE_TIMEOUT", "35"))

    async def _call_once(self, tool: str, args: dict) -> str:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
        url = f"{self.base_url}/{self._secret}/mcp"
        async with streamablehttp_client(url) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool(tool, args)
                return res.content[0].text

    def _call(self, tool: str, args: dict) -> str:
        attempts = 2 if tool in ("ping", "list_inbox", "whoami") else 1
        last = None
        for attempt in range(attempts):
            try:
                return asyncio.run(asyncio.wait_for(
                    self._call_once(tool, args), self.timeout))
            except Exception as exc:  # transport/timeout; never log URL
                last = exc
                if attempt + 1 < attempts:
                    time.sleep(1)
        raise last

    def list_inbox(self, recipient: str, unread_only: bool,
                   sender: str | None = None) -> list:
        # Bounded newest-300 page per channel (SQLite indexed sender
        # filter): never pull the whole inbox per poll, and a busy
        # channel cannot crowd another channel out of the page.
        args = {"recipient": recipient, "unread_only": unread_only,
                "limit": 300, "newest_first": True}
        if sender:
            args["sender"] = sender
        out = self._call("list_inbox", args)
        data = json.loads(out)
        if not isinstance(data, list):
            raise ValueError("upstream list_inbox did not return a list")
        return list(reversed(data))

    def post(self, sender: str, recipient: str, subject: str, body: str) -> dict:
        out = self._call("post_message", {"sender": sender,
                                          "recipient": recipient,
                                          "subject": subject, "body": body})
        return json.loads(out)

    def ack(self, message_id: str) -> dict:
        out = self._call("ack_message", {"message_id": message_id})
        return json.loads(out)

    def verify_identity(self) -> None:
        """Fail closed unless the upstream credential is exactly the
        scoped muse principal (issue #14, using server whoami #12).

        A legacy-admin or foreign-principal secret would silently drop
        the upstream ack-ownership restriction this bridge relies on,
        so any mismatch, malformed assertion, or unverifiable upstream
        refuses startup. The assertion carries no secret; error text
        never echoes upstream payloads or the secret-bearing URL.
        """
        try:
            data = json.loads(self._call("whoami", {}))
        except Exception:
            raise SystemExit(
                "could not verify upstream mailbox identity via whoami; "
                "refusing to start") from None
        principal = data.get("principal") if isinstance(data, dict) else None
        send_to = data.get("send_to") if isinstance(data, dict) else None
        # Scope must be proven, not just present: a non-empty list of
        # known destination names only. Wildcards ("*"), unknown or
        # out-of-scope destinations, blanks, duplicates, and any act_as
        # delegation all mean the credential is wider than this bridge.
        scope_ok = (
            isinstance(send_to, list) and len(send_to) > 0
            and all(isinstance(name, str) for name in send_to)
            and len({name.strip().lower() for name in send_to})
            == len(send_to)
            and {name.strip().lower() for name in send_to}
            <= UPSTREAM_SEND_TO_ALLOWLIST
            and data.get("act_as") == [])
        if (not isinstance(data, dict)
                or data.get("auth_mode") != "principal"
                or not isinstance(principal, str)
                or principal.strip().lower() != SENDER
                or not scope_ok):
            raise SystemExit(
                "upstream mailbox credential is not the scoped muse "
                "principal (admin or foreign identity); refusing to start")


class Journal:
    """Sent journal + durable idempotency/ack reservations.

    Security invariants (Dot R1 P1/P2):
    - Journal lives in a verified owner-only directory (mode & 0o077 == 0,
      owned by euid, not a symlink); an existing journal must be a regular
      owner-only file, never a symlink. Anything else: fail closed.
    - Every write goes to a fresh tmp file created O_CREAT|O_EXCL|O_NOFOLLOW
      with mode 0o600 from the first byte (no write-then-chmod window),
      fsync, atomic replace, fsync directory; tmp cleaned up on failure.
    - Corrupt/invalid journal: fail closed at startup. Starting empty
      would silently allow idempotency replay.
    - A post/ack reservation is persisted BEFORE the upstream call.
      Pending at startup becomes "unknown" (may have committed) and is
      never re-dispatched. Retention is bounded and explicit: last
      MAX_SENT_JOURNAL sent, MAX_IDEMPOTENCY_RECORDS reservations
      (oldest *done* pruned first; pending/unknown never pruned — if
      they alone fill retention, new keyed posts fail closed),
      MAX_ACKED_RECORDS acked ids.
    """

    def __init__(self, path: Path | None):
        self.path = path
        self.lock = threading.Lock()
        self.sent: list[dict] = []
        self.acked: list[str] = []
        # key hash -> {fingerprint, state: pending|unknown|done,
        #              recipient, entry_id?, created_at}
        self.reservations: dict[str, dict] = {}
        # message id -> {state: pending|unknown, created_at}
        self.ack_states: dict[str, dict] = {}
        if path is None:
            return
        self._verify_directory(path.parent)
        if path.exists() or path.is_symlink():
            self._load(path)
            changed = False
            for record in list(self.reservations.values()) + \
                    list(self.ack_states.values()):
                if record.get("state") == "pending":
                    record["state"] = "unknown"
                    changed = True
            if changed and self._save_locked() == "failed":
                raise SystemExit(
                    "journal: cannot persist pending->unknown transition; "
                    "refusing to start")

    # -- filesystem trust ---------------------------------------------------
    @staticmethod
    def _verify_directory(parent: Path) -> None:
        if not parent.exists():
            os.makedirs(parent, mode=0o700, exist_ok=True)
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise SystemExit("journal directory must be a real directory")
        if info.st_uid != os.geteuid():
            raise SystemExit("journal directory has an untrusted owner")
        if info.st_mode & 0o077:
            raise SystemExit(
                "journal directory must be owner-only (mode 700); "
                "refusing to start")

    def _load(self, path: Path) -> None:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise SystemExit("journal must be a regular file, not a symlink")
        if info.st_uid != os.geteuid():
            raise SystemExit("journal has an untrusted owner")
        if info.st_mode & 0o077:
            raise SystemExit("journal must be mode 600; refusing to start")
        try:
            data = json.loads(path.read_text())
            if not isinstance(data, dict):
                raise ValueError("journal root must be an object")
            sent = data.get("sent", [])
            acked = data.get("acked", [])
            reservations = data.get("reservations", {})
            ack_states = data.get("ack_states", {})
            legacy = data.get("idempotency", {})
            if not (isinstance(sent, list) and isinstance(acked, list)
                    and isinstance(reservations, dict)
                    and isinstance(ack_states, dict)
                    and isinstance(legacy, dict)):
                raise ValueError("journal schema invalid")
            for entry in sent:
                if not isinstance(entry, dict) or not all(
                        isinstance(entry.get(k), str) for k in
                        ("id", "sender", "recipient", "subject", "body",
                         "created_at")):
                    raise ValueError("journal sent entry invalid")
            if not all(isinstance(a, str) for a in acked):
                raise ValueError("journal acked invalid")
            for record in list(reservations.values()) + \
                    list(ack_states.values()):
                if not isinstance(record, dict) or record.get("state") \
                        not in ("pending", "unknown", "done"):
                    raise ValueError("journal reservation invalid")
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(
                f"journal corrupt/invalid ({type(exc).__name__}); "
                "fail closed, refusing to start") from exc
        self.sent = sent[-MAX_SENT_JOURNAL:]
        self.acked = acked[-MAX_ACKED_RECORDS:]
        self.reservations = reservations
        self.ack_states = ack_states
        # Migrate pre-reservation journals: key hash -> message id.
        by_id = {e["id"]: e for e in self.sent}
        for digest, msg_id in legacy.items():
            if digest in self.reservations or not isinstance(msg_id, str):
                continue
            entry = by_id.get(msg_id)
            if entry:
                self.reservations[digest] = {
                    "fingerprint": _post_fingerprint(
                        entry["recipient"], entry["subject"], entry["body"]),
                    "state": "done", "recipient": entry["recipient"],
                    "entry_id": msg_id, "created_at": entry["created_at"]}
            else:
                self.reservations[digest] = {
                    "fingerprint": None, "state": "unknown",
                    "recipient": None, "created_at": ""}

    def _save_locked(self) -> str:
        """Caller holds self.lock.

        Returns "ok" (durable), "failed" (pre-rename: old journal
        intact), or "uncertain" (rename landed, dir fsync failed: new
        journal is visible, durability unproven). Callers must keep
        memory consistent with the visible disk state on "uncertain".
        """
        if not self.path:
            return "ok"
        payload = json.dumps({
            "sent": self.sent[-MAX_SENT_JOURNAL:],
            "acked": self.acked[-MAX_ACKED_RECORDS:],
            "reservations": self.reservations,
            "ack_states": self.ack_states,
        }).encode()
        tmp = self.path.parent / (
            f".{self.path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
        fd = None
        renamed = False
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                fd = None
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            renamed = True
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            return "ok"
        except Exception:
            return "uncertain" if renamed else "failed"
        finally:
            if fd is not None:
                os.close(fd)
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            except Exception:
                pass

    # -- post reservations ----------------------------------------------------
    def reserve_post(self, key_hash: str, fingerprint: str,
                     recipient: str) -> tuple[str, dict | None]:
        """Returns (state, entry): reserved|done|conflict|unknown|pending."""
        with self.lock:
            existing = self.reservations.get(key_hash)
            if existing is not None:
                if existing.get("fingerprint") != fingerprint:
                    return "conflict", None
                if existing.get("state") == "done":
                    for entry in reversed(self.sent):
                        if entry.get("id") == existing.get("entry_id"):
                            return "done", dict(entry)
                    return "unknown", None
                return str(existing.get("state")), None
            # Capacity fail-closed BEFORE phase 1: at/over cap, enough
            # done keys must exist to prune back to cap after this
            # reservation, else refuse (500 unknown must not grow
            # unboundedly during an upstream outage).
            excess = len(self.reservations) + 1 - MAX_IDEMPOTENCY_RECORDS
            if excess > 0:
                done_count = sum(1 for v in self.reservations.values()
                                 if v.get("state") == "done")
                if done_count < excess:
                    raise JournalError(
                        "idempotency retention full of unresolved keys")
            # Phase 1: persist the pending reservation WITHOUT evicting
            # anything (retention may temporarily exceed the cap by the
            # in-flight records). A rejected/uncertain reservation must
            # never destroy a valid dedupe key.
            snapshot = {k: dict(v) for k, v in self.reservations.items()}
            self.reservations[key_hash] = {
                "fingerprint": fingerprint, "state": "pending",
                "recipient": recipient, "created_at": _now_iso()}
            outcome = self._save_locked()
            if outcome == "failed":
                self.reservations = snapshot
                raise JournalError("cannot persist post reservation")
            if outcome == "uncertain":
                # Pending record is visible on disk and in memory; all
                # prior keys intact. Nothing was sent; this key reads
                # pending->unknown, never a duplicate dispatch.
                raise JournalError(
                    "post reservation commit uncertain; key is reserved, "
                    "do not reuse it")
            # Phase 2: reservation durable — now prune oldest done keys
            # back to the cap. Failure here only leaves retention
            # temporarily over cap; restore evicted keys in memory to
            # match disk on pre-rename failure.
            if len(self.reservations) > MAX_IDEMPOTENCY_RECORDS:
                pre_prune = {k: dict(v)
                             for k, v in self.reservations.items()}
                while len(self.reservations) > MAX_IDEMPOTENCY_RECORDS:
                    done_keys = [k for k, v in self.reservations.items()
                                 if v.get("state") == "done"]
                    if not done_keys:
                        break
                    oldest = min(done_keys, key=lambda k: str(
                        self.reservations[k].get("created_at", "")))
                    del self.reservations[oldest]
                if self._save_locked() == "failed":
                    self.reservations = pre_prune
            return "reserved", None

    def complete_post(self, key_hash: str | None, entry: dict) -> None:
        with self.lock:
            self.sent.append(entry)
            self.sent = self.sent[-MAX_SENT_JOURNAL:]
            if key_hash and key_hash in self.reservations:
                self.reservations[key_hash].update(
                    {"state": "done", "entry_id": entry["id"]})
            if self._save_locked() == "failed":
                # In-memory state stays done (no same-process redispatch);
                # on disk the reservation is still pending -> unknown at
                # restart. Caller reports the honest receipt.
                # "uncertain" = receipt visible on disk; treat as saved.
                raise JournalPersistFailed(entry)

    def mark_post_unknown(self, key_hash: str) -> None:
        with self.lock:
            record = self.reservations.get(key_hash)
            if record is not None:
                record["state"] = "unknown"
                self._save_locked()

    # -- ack reservations -----------------------------------------------------
    def reserve_ack(self, message_id: str) -> str:
        """Returns reserved|acked|unknown|pending."""
        with self.lock:
            if message_id in self.acked:
                return "acked"
            existing = self.ack_states.get(message_id)
            if existing is not None:
                return str(existing.get("state"))
            # Two-phase like post reservations: persist pending WITHOUT
            # evicting first, so a rejected/uncertain reservation never
            # drops an unresolved ack record. Capacity fail-closed when
            # no unknown record can be pruned back to cap afterwards.
            excess = len(self.ack_states) + 1 - MAX_ACKED_RECORDS
            if excess > 0:
                unknown_count = sum(
                    1 for v in self.ack_states.values()
                    if v.get("state") == "unknown")
                if unknown_count < excess:
                    raise JournalError("ack state retention full")
            snapshot = {k: dict(v) for k, v in self.ack_states.items()}
            self.ack_states[message_id] = {
                "state": "pending", "created_at": _now_iso()}
            outcome = self._save_locked()
            if outcome == "failed":
                self.ack_states = snapshot
                raise JournalError("cannot persist ack reservation")
            if outcome == "uncertain":
                raise JournalError(
                    "ack reservation commit uncertain; ack is reserved, "
                    "do not retry blindly")
            if len(self.ack_states) > MAX_ACKED_RECORDS:
                pre_prune = {k: dict(v) for k, v in self.ack_states.items()}
                while len(self.ack_states) > MAX_ACKED_RECORDS:
                    unknown = [k for k, v in self.ack_states.items()
                               if v.get("state") == "unknown"]
                    if not unknown:
                        break
                    oldest = min(unknown, key=lambda k: str(
                        self.ack_states[k].get("created_at", "")))
                    del self.ack_states[oldest]
                if self._save_locked() == "failed":
                    self.ack_states = pre_prune
            return "reserved"

    def complete_ack(self, message_id: str) -> None:
        with self.lock:
            if message_id not in self.acked:
                self.acked.append(message_id)
                self.acked = self.acked[-MAX_ACKED_RECORDS:]
            self.ack_states.pop(message_id, None)
            if self._save_locked() == "failed":
                raise JournalPersistFailed(
                    {"id": message_id, "status": "acked"})

    def clear_ack(self, message_id: str) -> None:
        with self.lock:
            self.ack_states.pop(message_id, None)
            self._save_locked()

    def mark_ack_unknown(self, message_id: str) -> None:
        with self.lock:
            record = self.ack_states.get(message_id)
            if record is not None:
                record["state"] = "unknown"
                self._save_locked()

    def is_acked(self, message_id: str) -> bool:
        with self.lock:
            return message_id in self.acked


def _post_fingerprint(recipient: str, subject: str, body: str) -> str:
    canonical = json.dumps(
        {"recipient": recipient, "subject": subject, "body": body},
        ensure_ascii=False, sort_keys=True).encode()
    return hashlib.sha256(canonical).hexdigest()


def _key_hash(idempotency_key: str) -> str:
    return hashlib.sha256(idempotency_key.encode()).hexdigest()


class RateLimiter:
    def __init__(self, limit_per_min: int):
        self.limit = limit_per_min
        self.lock = threading.Lock()
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        if self.limit <= 0:
            return True, 0
        now = time.monotonic()
        with self.lock:
            bucket = self.hits[key]
            while bucket and bucket[0] <= now - 60:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False, max(1, int(60 - (now - bucket[0])) + 1)
            bucket.append(now)
            return True, 0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_inbox(raw: list) -> list[dict]:
    out = []
    for m in raw:
        if not isinstance(m, dict) or not m.get("id"):
            continue
        out.append({
            "id": str(m["id"]),
            "direction": "in",
            "sender": str(m.get("sender", "")).strip().lower(),
            "recipient": str(m.get("recipient", SENDER)).strip().lower(),
            "subject": str(m.get("subject", "")),
            "body": str(m.get("body", "")),
            "created_at": str(m.get("created_at", "")),
            "read": bool(m.get("read", False)),
        })
    return out


class Bridge:
    def __init__(self, config: Config, backend, audit_stream=None):
        self.config = config
        self.backend = backend
        self.journal = Journal(config.journal_path)
        self.rate_all = RateLimiter(config.rate_all_per_min)
        self.rate_write = RateLimiter(config.rate_write_per_min)
        self.audit_stream = audit_stream if audit_stream is not None else sys.stderr
        self._audit_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._inbox_cache: dict[tuple, tuple[float, list]] = {}
        self._cache_generation = 0
        self._fetch_locks: dict[tuple, threading.Lock] = {}
        self._fetch_locks_guard = threading.Lock()
        self._key_locks: dict[str, threading.Lock] = {}
        self._key_locks_guard = threading.Lock()

    def _locked(self, name: str) -> threading.Lock:
        with self._key_locks_guard:
            if len(self._key_locks) > 1000:
                for stale in [k for k, v in self._key_locks.items()
                              if not v.locked()]:
                    del self._key_locks[stale]
            return self._key_locks.setdefault(name, threading.Lock())

    def _inbox(self, unread_only: bool, force: bool = False,
               sender: str | None = None) -> list:
        ttl = self.config.cache_ttl_seconds
        key = (unread_only, sender)

        def cached_copy():
            with self._cache_lock:
                cached = self._inbox_cache.get(key)
                if cached and ttl > 0 and \
                        time.monotonic() - cached[0] < ttl:
                    return [dict(m) for m in cached[1]]
            return None

        hit = None if force else cached_copy()
        if hit is not None:
            return hit
        # Single-flight per (unread, sender): polling must not stack
        # slow upstream list calls.
        with self._fetch_locks_guard:
            fetch_lock = self._fetch_locks.setdefault(
                key, threading.Lock())
        with fetch_lock:
            hit = None if force else cached_copy()
            if hit is not None:
                return hit
            with self._cache_lock:
                generation = self._cache_generation
            fresh = _normalize_inbox(
                self.backend.list_inbox(SENDER, unread_only,
                                        sender=sender))
            with self._cache_lock:
                # TTL starts at completion, and an in-flight pre-ACK
                # snapshot must not repopulate after invalidation.
                if generation == self._cache_generation:
                    self._inbox_cache[key] = (
                        time.monotonic(), fresh)
            return [dict(m) for m in fresh]

    def _invalidate_cache(self) -> None:
        with self._cache_lock:
            self._cache_generation += 1
            self._inbox_cache.clear()

    def audit(self, **fields) -> None:
        # Audit lines carry route/status/timing only: never body, subject,
        # token, secret, or upstream URL.
        line = {"ts": _now_iso(), **fields}
        with self._audit_lock:
            print(json.dumps(line), file=self.audit_stream, flush=True)

    def check_token(self, presented: str | None) -> bool:
        expected = self.config.operator_token.encode()
        candidate = (presented or "").encode()
        # Always run compare_digest (also on missing header) to keep the
        # timing profile flat.
        return hmac.compare_digest(candidate, expected) and bool(presented)

    def list_messages(self, channel: str, unread_only: bool,
                      limit: int) -> list[dict]:
        # Per-channel upstream sender filter: newest-300 of THAT
        # channel, not newest-300 overall filtered locally.
        inbox = self._inbox(
            unread_only, sender=None if channel == "umum" else channel)
        sent = []
        if not unread_only:
            with self.journal.lock:
                sent = [dict(e) for e in self.journal.sent]
        if channel != "umum":
            sent = [m for m in sent if m["recipient"] == channel]
        merged = inbox + sent
        merged.sort(key=lambda m: m.get("created_at", ""))
        return merged[-limit:]

    def post_message(self, recipient: str, subject: str, body: str,
                     idempotency_key: str | None) -> tuple[dict, bool]:
        if not idempotency_key:
            entry = self._dispatch_post(recipient, subject, body, None)
            return entry, False
        key_hash = _key_hash(idempotency_key)
        fingerprint = _post_fingerprint(recipient, subject, body)
        # Serialize same-key sends in-process; the durable reservation
        # covers restart/other-process overlap.
        with self._locked(f"post:{key_hash}"):
            state, existing = self.journal.reserve_post(
                key_hash, fingerprint, recipient)
            if state == "done" and existing is not None:
                return existing, True
            if state == "conflict":
                raise IdempotencyConflict("idempotency_conflict")
            if state in ("unknown", "pending"):
                raise IdempotencyConflict("idempotency_unknown")
            try:
                entry = self._dispatch_post(
                    recipient, subject, body, key_hash)
            except UpstreamUnknown:
                self.journal.mark_post_unknown(key_hash)
                raise
            return entry, False

    def _dispatch_post(self, recipient: str, subject: str, body: str,
                       key_hash: str | None) -> dict:
        try:
            result = self.backend.post(SENDER, recipient, subject, body)
        except Exception as exc:
            # A timed-out post may already have committed upstream.
            raise UpstreamUnknown("upstream_unknown") from exc
        msg_id = str(result.get("id", "")) if isinstance(result, dict) else ""
        if not msg_id:
            raise UpstreamUnknown("upstream_unknown")
        entry = {
            "id": msg_id, "direction": "out", "sender": SENDER,
            "recipient": recipient, "subject": subject, "body": body,
            "created_at": _now_iso(), "read": True,
        }
        # Raises JournalPersistFailed if the receipt cannot persist;
        # the reservation then stays pending on disk -> unknown later.
        try:
            self.journal.complete_post(key_hash, entry)
        except JournalPersistFailed:
            self._invalidate_cache()
            raise
        self._invalidate_cache()
        return dict(entry)

    def ack_message(self, message_id: str) -> tuple[str, bool]:
        """Returns (status, already). status: acked | not_found.

        Ownership is enforced upstream by the scoped muse principal
        (ack only own recipient); forbidden maps to not_found so ids of
        other inboxes are not oracle-able. No local inbox-membership
        gate: an ackable message older than the newest-300 page must
        not 404. The scoped muse credential behind that guarantee is
        verified at startup via whoami (verify_identity, issue #14);
        legacy admin refuses to start (see RUNBOOK).
        """
        with self._locked(f"ack:{message_id}"):
            if self.journal.is_acked(message_id):
                return "acked", True
            state = self.journal.reserve_ack(message_id)
            if state == "acked":
                return "acked", True
            if state in ("unknown", "pending"):
                raise IdempotencyConflict("ack_unknown")
            try:
                result = self.backend.ack(message_id)
            except Exception as exc:
                self.journal.mark_ack_unknown(message_id)
                raise UpstreamUnknown("ack_unknown") from exc
            status = str(result.get("status", "")) \
                if isinstance(result, dict) else ""
            if status == "acked":
                try:
                    self.journal.complete_ack(message_id)
                except JournalPersistFailed:
                    # Upstream committed: cache must not keep serving
                    # the pre-ACK snapshot.
                    self._invalidate_cache()
                    raise
                self._invalidate_cache()
                return "acked", False
            if status in ("not_found", "forbidden"):
                self.journal.clear_ack(message_id)
                return "not_found", False
            self.journal.mark_ack_unknown(message_id)
            raise UpstreamUnknown("ack_unknown")


def make_handler(bridge: Bridge):
    class Handler(BaseHTTPRequestHandler):
        server_version = "mailbox-bridge"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = 15  # socket inactivity; upstream wait is not socket I/O

        # -- plumbing -----------------------------------------------------
        def log_message(self, fmt, *args):  # audit() replaces access log
            pass

        def _client_key(self) -> str:
            ip = self.client_address[0]
            if bridge.config.trust_proxy:
                forwarded = self.headers.get("X-Forwarded-For", "")
                if forwarded:
                    # Last entry = appended by our own proxy; the leftmost
                    # is client-controlled. Runbook still requires the
                    # proxy to overwrite the header before TRUST_PROXY=1.
                    ip = forwarded.split(",")[-1].strip() or ip
            return hashlib.sha256(ip.encode()).hexdigest()[:16]

        def _send_json(self, status: int, payload: dict,
                       extra_headers: dict | None = None) -> None:
            body = json.dumps(payload).encode()
            # Early replies (401/413/415/429...) may leave a request body
            # unread; close instead of poisoning HTTP/1.1 keep-alive.
            length = self.headers.get("Content-Length", "0")
            if length.isdigit() and int(length) > 0 and \
                    not getattr(self, "_body_consumed", False):
                self.close_connection = True
            self.send_response(status)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            origin = self.headers.get("Origin", "").rstrip("/")
            if origin and origin in bridge.config.cors_origins:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _error(self, status: int, code: str, message: str,
                   extra_headers: dict | None = None) -> None:
            self._send_json(status, {"error": code, "message": message},
                            extra_headers)

        def _presented_token(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            header = self.headers.get("X-Operator-Token", "").strip()
            return header or None

        def _read_json_body(self) -> tuple[dict | None, int]:
            content_type = self.headers.get("Content-Type", "")
            if not content_type.lower().startswith("application/json"):
                self._error(415, "unsupported_media_type",
                            "Content-Type must be application/json")
                return None, 415
            length = self.headers.get("Content-Length")
            if length is None or not length.isdigit():
                self._error(411, "length_required",
                            "Content-Length is required")
                return None, 411
            if int(length) > MAX_REQUEST_BYTES:
                self._error(413, "payload_too_large", "request body too large")
                return None, 413
            raw = self.rfile.read(int(length))
            self._body_consumed = True
            if len(raw) != int(length):
                self._error(400, "invalid_json", "body truncated")
                return None, 400
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._error(400, "invalid_json", "body must be valid JSON")
                return None, 400
            if not isinstance(data, dict):
                self._error(400, "invalid_json", "body must be a JSON object")
                return None, 400
            return data, 200

        # -- routing ------------------------------------------------------
        def _dispatch(self) -> None:
            self._body_consumed = False
            started = time.monotonic()
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(parsed.query)
            # Fixed route template for audit; never log a raw unmatched
            # path (it can carry tokens/ids pasted into a URL).
            if path in ("/health", "/messages"):
                route = path
            elif re.fullmatch(r"/messages/[^/]+/ack", path):
                route = "/messages/:id/ack"
            else:
                route = "/<unmatched>"
            status = 500
            audit_extra: dict = {}
            try:
                status = self._route(path, query, audit_extra)
            except BrokenPipeError:
                status = 499
            except Exception as exc:  # never leak internals to the client
                audit_extra["err"] = type(exc).__name__
                try:
                    self._error(502, "upstream_error",
                                "mailbox upstream unavailable")
                    status = 502
                except Exception:
                    status = 500
            bridge.audit(
                client=self._client_key(), method=self.command, route=route,
                status=status,
                ms=int((time.monotonic() - started) * 1000), **audit_extra)

        def _route(self, path: str, query: dict, audit_extra: dict) -> int:
            if len(self.headers) > 64 or any(
                    len(v) > 8192 for v in self.headers.values()):
                self._error(431, "headers_too_large", "headers too large")
                return 431
            # CORS preflight: only exact allowlisted origins.
            if self.command == "OPTIONS":
                origin = self.headers.get("Origin", "").rstrip("/")
                if origin and origin in bridge.config.cors_origins:
                    self.send_response(204)
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Methods",
                                     "GET, POST, OPTIONS")
                    self.send_header(
                        "Access-Control-Allow-Headers",
                        "Authorization, Content-Type, Idempotency-Key, "
                        "X-Operator-Token")
                    self.send_header("Access-Control-Max-Age", "600")
                    self.send_header("Vary", "Origin")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return 204
                self._error(403, "cors_origin_denied", "origin not allowed")
                return 403

            allowed, retry = bridge.rate_all.allow(self._client_key())
            if not allowed:
                self._error(429, "rate_limited", "too many requests",
                            {"Retry-After": str(retry)})
                return 429

            if path == "/health":
                if self.command != "GET":
                    self._error(405, "method_not_allowed", "GET only")
                    return 405
                self._send_json(200, {"ok": True, "service": "mailbox-bridge",
                                      "version": VERSION})
                return 200

            if not bridge.check_token(self._presented_token()):
                self._error(401, "unauthorized", "operator token required")
                return 401

            if path == "/messages" and self.command == "GET":
                return self._get_messages(query, audit_extra)
            if path == "/messages" and self.command == "POST":
                return self._post_message(audit_extra)
            ack_match = re.fullmatch(r"/messages/([^/]+)/ack", path)
            if ack_match and self.command == "POST":
                return self._ack(urllib.parse.unquote(ack_match.group(1)),
                                 audit_extra)
            if path == "/messages" or ack_match:
                self._error(405, "method_not_allowed", "method not allowed")
                return 405
            self._error(404, "not_found", "unknown route")
            return 404

        def _write_rate_ok(self) -> bool:
            allowed, retry = bridge.rate_write.allow(self._client_key())
            if not allowed:
                self._error(429, "rate_limited", "too many writes",
                            {"Retry-After": str(retry)})
            return allowed

        def _get_messages(self, query: dict, audit_extra: dict) -> int:
            channel = (query.get("channel", ["umum"])[0] or "umum")
            channel = channel.strip().lower()
            if channel not in CHANNELS:
                self._error(400, "invalid_channel", "unknown channel")
                return 400
            unread_raw = query.get("unread", ["0"])[0]
            if unread_raw not in ("0", "1", "true", "false"):
                self._error(400, "invalid_unread", "unread must be 0 or 1")
                return 400
            unread_only = unread_raw in ("1", "true")
            limit_raw = query.get("limit", ["100"])[0]
            if not limit_raw.isdigit() or not (1 <= int(limit_raw) <= 200):
                self._error(400, "invalid_limit", "limit must be 1..200")
                return 400
            audit_extra["channel"] = channel
            messages = bridge.list_messages(channel, unread_only,
                                            int(limit_raw))
            audit_extra["count"] = len(messages)
            self._send_json(200, {"channel": channel, "messages": messages})
            return 200

        def _post_message(self, audit_extra: dict) -> int:
            if not self._write_rate_ok():
                return 429
            data, body_status = self._read_json_body()
            if data is None:
                return body_status
            unknown = set(data) - {"recipient", "subject", "body", "sender"}
            if unknown:
                self._error(400, "unknown_fields",
                            "only recipient, subject, body are accepted")
                return 400
            sender = str(data.get("sender", SENDER)).strip().lower()
            if sender != SENDER:
                self._error(403, "sender_forbidden",
                            "sender is always muse")
                return 403
            recipient = str(data.get("recipient", "")).strip().lower()
            if recipient not in RECIPIENT_ALLOWLIST:
                self._error(400, "recipient_not_allowed",
                            "recipient is not on the allowlist")
                return 400
            body = data.get("body")
            if not isinstance(body, str) or not body.strip():
                self._error(400, "invalid_body", "body is required")
                return 400
            if len(body) > MAX_BODY_CHARS:
                self._error(400, "invalid_body",
                            f"body exceeds {MAX_BODY_CHARS} chars")
                return 400
            subject = data.get("subject")
            if subject is None or (isinstance(subject, str)
                                   and not subject.strip()):
                first_line = body.strip().splitlines()[0]
                subject = ("[GRUP] " + first_line)[:80]
            if not isinstance(subject, str) or len(subject) > MAX_SUBJECT_CHARS:
                self._error(400, "invalid_subject",
                            f"subject must be <= {MAX_SUBJECT_CHARS} chars")
                return 400
            idempotency_key = self.headers.get("Idempotency-Key", "").strip()
            if len(idempotency_key) > 128:
                self._error(400, "invalid_idempotency_key", "key too long")
                return 400
            audit_extra["recipient"] = recipient
            try:
                entry, duplicate = bridge.post_message(
                    recipient, subject, body, idempotency_key or None)
            except IdempotencyConflict as exc:
                audit_extra["err"] = exc.code
                self._error(409, exc.code,
                            "idempotency key conflict or unknown outcome; "
                            "do not resend with a new key before checking")
                return 409
            except UpstreamUnknown as exc:
                audit_extra["err"] = exc.code
                self._error(502, exc.code,
                            "upstream outcome unknown; message may have "
                            "been posted, check before resending")
                return 502
            except JournalPersistFailed as exc:
                audit_extra["err"] = "journal_persist_failed"
                audit_extra["msg_id"] = exc.entry.get("id")
                self._send_json(503, {
                    "error": "journal_persist_failed",
                    "message": "message posted upstream but local receipt "
                               "could not persist; do not resend",
                    "id": exc.entry.get("id"), "status": "posted"})
                return 503
            except JournalError:
                audit_extra["err"] = "journal_unavailable"
                self._error(503, "journal_unavailable",
                            "local journal unavailable; nothing was sent")
                return 503
            audit_extra["msg_id"] = entry["id"]
            audit_extra["duplicate"] = duplicate
            self._send_json(200 if duplicate else 201, {
                "id": entry["id"], "status": "posted",
                "recipient": entry["recipient"],
                "created_at": entry["created_at"],
                "duplicate": duplicate,
            })
            return 200 if duplicate else 201

        def _ack(self, message_id: str, audit_extra: dict) -> int:
            if not self._write_rate_ok():
                return 429
            if not MSG_ID_RE.fullmatch(message_id):
                self._error(400, "invalid_message_id", "bad message id")
                return 400
            # Enforce the body limit BEFORE any mutation; oversized or
            # malformed length must not ack.
            length = self.headers.get("Content-Length", "0")
            if not length.isdigit():
                self._error(411, "length_required",
                            "Content-Length is required")
                return 411
            if int(length) > MAX_REQUEST_BYTES:
                self._error(413, "payload_too_large",
                            "request body too large")
                return 413
            if int(length) > 0:
                self.rfile.read(int(length))
                self._body_consumed = True
            audit_extra["msg_id"] = message_id
            try:
                status, already = bridge.ack_message(message_id)
            except IdempotencyConflict as exc:
                audit_extra["err"] = exc.code
                self._error(409, exc.code,
                            "ack outcome unknown; do not retry blindly")
                return 409
            except UpstreamUnknown as exc:
                audit_extra["err"] = exc.code
                self._error(502, exc.code,
                            "ack outcome unknown upstream")
                return 502
            except JournalPersistFailed as exc:
                audit_extra["err"] = "journal_persist_failed"
                self._send_json(503, {
                    "error": "journal_persist_failed",
                    "message": "acked upstream but local receipt could "
                               "not persist",
                    "id": message_id, "status": "acked"})
                return 503
            except JournalError:
                audit_extra["err"] = "journal_unavailable"
                self._error(503, "journal_unavailable",
                            "local journal unavailable; nothing was acked")
                return 503
            if status == "not_found":
                self._error(404, "message_not_found", "no such message")
                return 404
            audit_extra["already"] = already
            self._send_json(200, {"id": message_id, "status": "acked",
                                  "already": already})
            return 200

        do_GET = _dispatch
        do_POST = _dispatch
        do_OPTIONS = _dispatch
        do_PUT = _dispatch
        do_PATCH = _dispatch
        do_DELETE = _dispatch
        do_HEAD = _dispatch

    return Handler


class BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    max_connections = 32

    def __init__(self, *args, **kwargs):
        self._conn_sem = threading.BoundedSemaphore(self.max_connections)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def serve(config: Config, backend, host: str, port: int) -> BridgeHTTPServer:
    bridge = Bridge(config, backend)
    return BridgeHTTPServer((host, port), make_handler(bridge))


def main() -> None:
    config = Config.from_env()
    backend = McpMailboxBackend()
    backend.verify_identity()
    host = os.environ.get("MAILBOX_BRIDGE_HOST", "127.0.0.1")
    port = int(os.environ.get("MAILBOX_BRIDGE_PORT", "8790"))
    server = serve(config, backend, host, port)
    print(json.dumps({"ts": _now_iso(), "event": "listening",
                      "host": host, "port": port,
                      "cors_origins": len(config.cors_origins)}),
          file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
