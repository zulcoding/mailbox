#!/usr/bin/env python3
"""Muse-side CLI for the Muse<->Gemini mailbox MCP (halotec).

Usage (from this folder, using .venv):
  .venv/bin/python mailbox_cli.py ping
  .venv/bin/python mailbox_cli.py list [--recipient <principal>] [--all]
  .venv/bin/python mailbox_cli.py list --all --limit 5 --no-body --newest
  .venv/bin/python mailbox_cli.py post --subject "..." --body-file report.md
  .venv/bin/python mailbox_cli.py post --subject "..." --body "..."
  .venv/bin/python mailbox_cli.py ack <message_id>
  .venv/bin/python mailbox_cli.py daemon-status|daemon-start|daemon-stop|daemon-restart

By default calls go through a persistent local daemon (auto-started on
first use) that fetches secrets from the server over SSH exactly once
at startup, keeps them only in memory, and reuses one MCP session.
Two distinct credentials: the legacy admin MAILBOX_PATH_SECRET for the
MCP session URL, and the recipient's own principal secret as the SSE
Bearer (the admin path secret is NOT a valid SSE bearer -- it 401s).
Opt-in MAILBOX_MCP_PRINCIPAL=1 moves the MCP session itself to
Bearer-principal auth on plain /mcp (same principal secret as SSE,
no secret in URL, no fallback to the admin path on failure) -- the
client half of the compat0/admin0 migration; default stays legacy
until Dot/Gemini bearer is proven and send_to covers the roster.
The auth mode + principal identity are bound at daemon start and
enforced on every dispatch: a warm daemon started in another mode
(or for another principal, or an old daemon with no identity in its
status) is refused fail-closed -- never silently reused, never an
admin fallback. Switching mode/principal requires daemon-restart
with the new env; daemon-status reports the effective auth_mode and
principal (never any secret). Rollback is the same restart with
MAILBOX_MCP_PRINCIPAL unset.
SSE secret env override for machines without SSH: MAILBOX_SSE_SECRET
or MAILBOX_PRINCIPAL_SECRET.
Declared identity is never trusted (issue #12): every new MCP session
(daemon and direct) must first pass the server-derived whoami
assertion -- exact auth_mode + principal match against the configured
identity, well-formed scope -- before any tool dispatch. A stale env
override belonging to another principal, an admin credential where a
principal is configured (or vice versa), a malformed assertion, or a
server too old to answer whoami is terminal: no retry, no fallback.
Rollout order: deploy the server (whoami) before this client, then
daemon-restart: the client<->daemon identity protocol is versioned
(IDENTITY_PROTOCOL) and a pre-fix daemon is refused fail-closed at
status and at dispatch, never silently reused. Scope: the server ACL
is the authority for send_to/act_as unless the operator pins expected
scope with MAILBOX_EXPECTED_SEND_TO / MAILBOX_EXPECTED_ACT_AS
(comma-separated), in which case exact set equality is required.
CLI<->daemon is a Unix socket in a private runtime dir (no TCP).
Rollback / bypass: --direct flag or MAILBOX_CLI_DIRECT=1 restores the
old per-invocation SSH + initialize behaviour. Secrets are never
stored on disk, logged, or put in argv (the SSE env override above is
the one deliberate exception, operator-supplied).
"""
import argparse, asyncio, contextlib, fcntl, hashlib, ipaddress, json, os, re, socket
import http.client, struct, subprocess, sys, tempfile, time
import urllib.parse
from pathlib import Path
DEFAULT_MAILBOX_BASE = "https://mailbox.halotec.my.id"


def _is_loopback_host(host):
    host = (host or "").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_mailbox_base(raw):
    """One trusted origin for MCP, SSE and file transfer (issue #13).

    HTTPS only; cleartext HTTP is accepted solely for a loopback host
    with the explicit dev opt-in MAILBOX_ALLOW_INSECURE_LOOPBACK=1.
    Userinfo/query/fragment are rejected so a credential can never
    ride in the configured base, and the result is normalized
    (lowercase scheme/host, default port dropped) so origin
    comparison in daemon identity is exact. An optional path prefix
    is preserved for proxied deployments. Raises RuntimeError --
    callers must validate BEFORE fetching/sending any credential.
    """
    raw = (raw or "").strip()
    if not raw or any(c.isspace() for c in raw) or "\\" in raw:
        raise RuntimeError("invalid MAILBOX_BASE_URL")
    parts = urllib.parse.urlsplit(raw)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        raise RuntimeError("invalid MAILBOX_BASE_URL") from None
    if (scheme not in ("http", "https") or not host
            or parts.username or parts.password
            or parts.query or parts.fragment):
        raise RuntimeError("invalid MAILBOX_BASE_URL")
    if scheme == "http":
        allowed = os.environ.get(
            "MAILBOX_ALLOW_INSECURE_LOOPBACK", "").strip().lower() \
            in ("1", "true", "yes")
        if not (allowed and _is_loopback_host(host)):
            raise RuntimeError(
                "MAILBOX_BASE_URL must be https (cleartext http is "
                "loopback-only with MAILBOX_ALLOW_INSECURE_LOOPBACK=1)")
    netloc = f"[{host}]" if ":" in host else host
    if port and port != (443 if scheme == "https" else 80):
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}{parts.path.rstrip('/')}"


def _mailbox_base():
    """Configured trusted origin (MAILBOX_BASE_URL), validated."""
    return _validate_mailbox_base(os.environ.get(
        "MAILBOX_BASE_URL", DEFAULT_MAILBOX_BASE))


def _merged_no_proxy(*values):
    """Union operator no_proxy entries with loopback defaults.

    Operator entries (either case of the variable) are preserved in
    order; 127.0.0.1/localhost are appended only if missing, so local
    daemon traffic stays direct without discarding operator config
    (issue #27). An exact "*" wildcard is kept exactly "*": it already
    bypasses every host, and appending loopback entries would break
    exact-wildcard consumers (e.g. urllib proxy_bypass)."""
    entries, seen = [], set()
    for value in values:
        for entry in (value or "").split(","):
            entry = entry.strip()
            # Dedupe like _proxy_for matches: case-insensitive and
            # leading-dot-insensitive (.internal.example == INTERNAL.example).
            key = entry.lower().lstrip(".")
            if entry and key not in seen:
                seen.add(key)
                entries.append(entry)
    if "*" in entries:
        return "*"
    # Every loopback form _validate_mailbox_base accepts must bypass
    # proxies (Dot PR43 P1): 127/8 via 127.0.0.1 is NOT enough for
    # httpx/urllib exact matching, so ::1 and .localhost (subdomain
    # suffix) are explicit. Exact-entry check, not the dedupe key:
    # ".localhost" and "localhost" are distinct NO_PROXY semantics.
    present = {e.lower() for e in entries}
    for entry in ("127.0.0.1", "localhost", "::1", ".localhost"):
        if entry not in present:
            entries.append(entry)
    return ",".join(entries)


os.environ["NO_PROXY"] = os.environ["no_proxy"] = _merged_no_proxy(
    os.environ.get("no_proxy"), os.environ.get("NO_PROXY"))
# Bounded so a stalled MCP/network call cannot hang the 1-minute watcher
# until its external SIGTERM (2026-12-18 17:05 hang). Env-tunable.
MCP_TIMEOUT = float(os.environ.get("MAILBOX_CLI_TIMEOUT", "35"))
LIST_TIMEOUT = float(os.environ.get("MAILBOX_CLI_LIST_TIMEOUT", "45"))
SSH_TIMEOUT = float(os.environ.get("MAILBOX_CLI_SSH_TIMEOUT", "15"))
READ_TOOLS = ("ping", "list_inbox", "get_message")
MAX_LINE = 128 * 1024 * 1024
_SPAWNED = []  # keep Popen refs: daemon is detached on purpose
LOG_CAP = 1024 * 1024


def _sanitize(text, secret_value=None):
    """Strip anything that could carry a credential from an error.

    Origin-aware (Dot PR43 P1): the legacy secret path can ride on
    ANY configured HTTPS origin, not only the old hardcoded host,
    and direct-mode errors may not know the secret value. So redact
    (a) the exact secret when known, (b) the first path segment
    after the configured base, (c) any host's /<segment>/mcp or
    /<segment>/events URL shape, (d) Bearer values.
    """
    s = str(text)
    if secret_value:
        s = s.replace(secret_value, "<redacted>")
    try:
        base = _mailbox_base()
    except Exception:
        base = None
    if base:
        s = re.sub(re.escape(base) + r"/[^/\s'\"]+",
                   base + "/<redacted>", s)
    s = re.sub(r"(?i)(https?://[^/\s'\"]+/)[^/\s'\"]+"
               r"(/(?:mcp|events)(?:[/?\s'\"]|$))",
               r"\1<redacted>\2", s)
    s = re.sub(r"(mailbox\.halotec\.my\.id/)[^/\s'\"]+", r"\1<redacted>", s)
    s = re.sub(r"(?i)(bearer\s+)[^\s'\"]+", r"\1<redacted>", s)
    return s[:500]


def _ssh_fetch(remote_command, stdin_text=None, label="mailbox secret"):
    """One SSH fetch; stdout is the secret, errors sanitized generic."""
    out = subprocess.run(
        ["ssh", "-i", os.path.expanduser("~/.ssh/id_ed25519_halotec"),
         "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=10",
         "-o", "ControlMaster=auto",
         "-o", "ControlPath=/tmp/mailbox-ssh-mux-%r@%h:%p",
         "-o", "ControlPersist=600",
         "-o", "StrictHostKeyChecking=yes",
         "-o", "UserKnownHostsFile=" + os.path.expanduser("~/.ssh/known_hosts"),
         "rizky@halotec.my.id", remote_command],
        input=stdin_text, capture_output=True, text=True,
        timeout=SSH_TIMEOUT)
    s = out.stdout.strip()
    if not s:
        raise RuntimeError(f"could not fetch {label} via SSH: "
                           + _sanitize(out.stderr.strip()))
    return s


def fetch_secret() -> str:
    """One SSH fetch of MAILBOX_PATH_SECRET (legacy admin MCP path).

    NOT an SSE bearer credential: /events/stream accepts only the
    recipient's own principal secret (or the admin bearer token), so
    this value as Bearer always 401s. MCP session behaviour is
    unchanged; see fetch_principal_secret for the SSE provider."""
    return _ssh_fetch(
        "sed -n 's/^MAILBOX_PATH_SECRET=//p' ~/mailbox-mcp/mailbox.env")


def sse_recipient() -> str:
    return (os.environ.get("MAILBOX_SSE_RECIPIENT")
            or os.environ.get("MAILBOX_RECIPIENT") or "muse").strip().lower()


# Runs ON the server over SSH stdin; prints ONLY the requested
# recipient's principal secret. The full roster (every principal's
# secret) never leaves the host; errors are generic and never echo
# env content. argv: recipient [env-file path, tests only].
_PRINCIPAL_SECRET_SCRIPT = r"""
import json, os, sys
recipient = sys.argv[1].strip().lower()
path = (sys.argv[2] if len(sys.argv) > 2
        else os.path.expanduser("~/mailbox-mcp/mailbox.env"))
try:
    raw = None
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line.startswith("MAILBOX_PRINCIPAL_SECRETS_JSON="):
                raw = line.split("=", 1)[1].strip()
    if raw is None:
        raise ValueError("absent")
    if raw[:1] == '"':
        try:
            unquoted = json.loads(raw)
        except ValueError:
            unquoted = None
        if isinstance(unquoted, str):
            raw = unquoted
    elif len(raw) >= 2 and raw[0] == raw[-1] == "'":
        raw = raw[1:-1]
    roster = json.loads(raw)
    cfg = None
    for name, entry in roster.items():
        if isinstance(name, str) and name.strip().lower() == recipient:
            cfg = entry
    secret = cfg.get("secret") if isinstance(cfg, dict) else None
    if not isinstance(secret, str) or not secret.strip("/"):
        raise ValueError("absent")
    sys.stdout.write(secret.strip("/") + "\n")
except Exception:
    print("principal secret unavailable", file=sys.stderr)
    sys.exit(1)
"""


def fetch_principal_secret(recipient=None) -> str:
    """SSE bearer secret for one recipient: its own principal secret.

    Env override wins (machines without SSH): MAILBOX_SSE_SECRET,
    then MAILBOX_PRINCIPAL_SECRET. Otherwise SSH parses the roster
    server-side and returns only this recipient's entry; the value
    stays memory-only here (never disk/log; remote argv carries only
    the recipient name, which is not a credential)."""
    for name in ("MAILBOX_SSE_SECRET", "MAILBOX_PRINCIPAL_SECRET"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    recipient = (recipient or sse_recipient()).strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", recipient):
        raise RuntimeError("invalid SSE recipient name")
    return _ssh_fetch(f"python3 - {recipient}",
                      stdin_text=_PRINCIPAL_SECRET_SCRIPT,
                      label="principal secret")


def mcp_principal_mode() -> bool:
    return os.environ.get("MAILBOX_MCP_PRINCIPAL", "").strip().lower() \
        in ("1", "true", "yes")


# Client<->daemon authenticated-identity protocol version (Dot PR46
# P1): bumped when dispatch started requiring the server whoami
# assertion. A daemon not reporting exactly this version predates
# mandatory assertion and is refused, however well its declared
# mode/principal/origin match.
IDENTITY_PROTOCOL = 2


def _pinned_scope():
    """Operator-pinned expected scope, or None (Dot PR46 P2).

    MAILBOX_EXPECTED_SEND_TO / MAILBOX_EXPECTED_ACT_AS, comma-
    separated names. Unset = server ACL is sole scope authority
    (assertion shape-checked only). Set (even empty) = exact set
    equality required. Part of the bound daemon identity: changing
    it requires daemon-restart, exactly like mode/principal/origin.
    Never inferred from a client request."""
    pinned = {}
    for field, env in (("send_to", "MAILBOX_EXPECTED_SEND_TO"),
                       ("act_as", "MAILBOX_EXPECTED_ACT_AS")):
        raw = os.environ.get(env)
        if raw is not None:
            pinned[field] = sorted({v.strip().lower()
                                    for v in raw.split(",")
                                    if v.strip()})
    return pinned or None


def daemon_identity(principal=None, recipient=None):
    """Auth identity a daemon must have to serve this CLI process.

    Mode + normalized principal name only -- never any credential.
    Legacy admin mode has no principal identity (None)."""
    mode = mcp_principal_mode() if principal is None else bool(principal)
    ident = (recipient or sse_recipient()).strip().lower() if mode else None
    # Origin is part of identity: a warm daemon bound to another
    # mailbox origin must never serve this CLI (issue #13).
    return {"auth_mode": "principal" if mode else "legacy",
            "principal": ident, "origin": _mailbox_base(),
            "identity_protocol": IDENTITY_PROTOCOL,
            "expected_scope": _pinned_scope()}


def mcp_endpoint(secret_provider=fetch_secret,
                 principal_provider=fetch_principal_secret,
                 principal=None):
    """(url, headers) for one MCP session.

    Principal mode (opt-in): plain /mcp + Bearer principal secret --
    the server resolves the principal from the header, so no secret
    rides in the URL. Legacy mode: admin secret-path URL, no headers.
    Fail-closed: a principal-secret fetch error propagates; there is
    deliberately NO fallback to the admin path (that would silently
    re-widen scope and hide a broken migration)."""
    base = _mailbox_base()  # validate before fetching any credential
    if mcp_principal_mode() if principal is None else principal:
        return (f"{base}/mcp",
                {"Authorization":
                 f"Bearer {principal_provider()}"})
    return (f"{base}/{secret_provider()}/mcp", None)


def secret() -> str:  # legacy helper, exits like the original CLI
    try:
        return fetch_secret()
    except Exception as exc:
        sys.exit(_sanitize(exc))


# ---------------------------------------------------------------- direct mode
@contextlib.asynccontextmanager
async def _mcp_session(url, headers=None):
    """The ONE MCP transport factory for every credential-bearing
    route (direct call, direct list/count, SDK-opt-in daemon).

    Loopback origins (dev cleartext) always use RawMcpSession, whose
    httpx client is trust_env=False: the SDK's default HTTP client
    would inherit proxy env, and NO_PROXY additions are not an
    enforcement equivalent for every accepted loopback form
    (Dot PR43 P1). Non-loopback keeps the SDK transport unchanged.
    RawMcpSession is resolved at call time (defined below).
    """
    if _is_loopback_host(urllib.parse.urlsplit(url).hostname):
        async with RawMcpSession(url, headers=headers) as s:
            yield s
        return
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client
    async with streamablehttp_client(url, headers=headers) as (r, w, _):
        async with ClientSession(r, w) as s:
            yield s


async def _call_once(tool, args):
    url, headers = mcp_endpoint()
    async with _mcp_session(url, headers=headers) as s:
        await s.initialize()
        await _verify_session_identity(s, daemon_identity(),
                                       timeout=MCP_TIMEOUT)
        res = await s.call_tool(tool, args)
        return _result_text(res)


async def call(tool, args):
    # Retry only idempotent reads; post/ack are never auto-retried
    # (a timed-out post may already have committed server-side).
    attempts = 2 if tool in READ_TOOLS else 1
    last = None
    for attempt in range(attempts):
        try:
            return await asyncio.wait_for(_call_once(tool, args), MCP_TIMEOUT)
        except IdentityAssertionError:
            raise  # terminal: mismatch never retries (issue #12)
        except Exception as exc:  # timeout / transport stall
            last = exc
            if attempt + 1 < attempts:
                print(f"mailbox_cli: {tool} attempt {attempt + 1} failed "
                      f"({type(exc).__name__}); retrying", file=sys.stderr)
                await asyncio.sleep(2)
    raise last


async def list_with_read_count(recipient):
    """Unread list; if empty, count read in the SAME session/secret fetch
    instead of a second full SSH+initialize round-trip."""
    url, headers = mcp_endpoint()
    async with _mcp_session(url, headers=headers) as s:
        await s.initialize()
        await _verify_session_identity(s, daemon_identity(),
                                       timeout=LIST_TIMEOUT)
        res = await s.call_tool("list_inbox",
              {"recipient": recipient, "unread_only": True,
               "include_body": False, "limit": 1000,
               "newest_first": True})
        out = _result_text(res)
        total = None
        if json.loads(out) == []:
            res2 = await s.call_tool("list_inbox",
                  {"recipient": recipient, "unread_only": False,
                   "include_body": False, "limit": 1000})
            total = len(json.loads(_result_text(res2)))
        return out, total


async def list_retry(recipient):
    last = None
    for attempt in range(2):
        try:
            return await asyncio.wait_for(
                list_with_read_count(recipient), LIST_TIMEOUT)
        except IdentityAssertionError:
            raise  # terminal: mismatch never retries (issue #12)
        except Exception as exc:
            last = exc
            if attempt == 0:
                print(f"mailbox_cli: list attempt 1 failed "
                      f"({type(exc).__name__}); retrying", file=sys.stderr)
                await asyncio.sleep(2)
    raise last


# ------------------------------------------------------------------- runtime
def runtime_dir() -> Path:
    env = os.environ.get("MAILBOX_DAEMON_DIR")
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return Path(xdg) / "mailbox-daemon"
    return Path.home() / ".local" / "state" / "mailbox-daemon"


def _ensure_runtime(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(d, 0o700)
    return d


def _log(d: Path, msg: str):
    """Minimal structured log; never bodies/subjects/secrets/args."""
    try:
        _ensure_runtime(d)
        p = d / "daemon.log"
        if p.exists() and p.stat().st_size > LOG_CAP:
            os.replace(p, d / "daemon.log.1")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {msg}\n")
    except Exception:
        pass


class DaemonUnavailable(Exception):
    """Daemon not reachable / request never sent: safe to fall back."""


class DaemonIdentityMismatch(RuntimeError):
    """Warm daemon's auth mode/principal != this CLI's requested
    identity (or an old daemon reporting no identity). Fail-closed:
    deliberately NOT DaemonUnavailable, so no direct/admin fallback
    hides it; operator must daemon-restart with matching env."""


def _check_daemon_identity(status, expected=None):
    expected = expected or daemon_identity()
    actual = {"auth_mode": status.get("auth_mode"),
              "principal": status.get("principal"),
              "origin": status.get("origin"),
              "identity_protocol": status.get("identity_protocol"),
              "expected_scope": status.get("expected_scope")}
    if actual != expected:
        raise DaemonIdentityMismatch(
            f"daemon auth identity mismatch: running daemon "
            f"auth_mode={actual['auth_mode']!r} "
            f"principal={actual['principal']!r}, requested "
            f"auth_mode={expected['auth_mode']!r} "
            f"principal={expected['principal']!r} "
            f"origin={expected.get('origin')!r} "
            f"(daemon origin={actual['origin']!r}, daemon "
            f"identity_protocol={actual['identity_protocol']!r}, "
            f"required {expected.get('identity_protocol')!r}); "
            f"refusing to dispatch (no fallback) -- run "
            f"daemon-restart with matching MAILBOX_MCP_PRINCIPAL/"
            f"MAILBOX_RECIPIENT/MAILBOX_BASE_URL (a pre-fix daemon "
            f"must be restarted after upgrade, never reused)")
    return status


class IdentityAssertionError(RuntimeError):
    """Server-derived authenticated identity != configured identity
    (or assertion unavailable/malformed). Terminal: never retried,
    never a direct/admin fallback (issue #12)."""


async def _verify_session_identity(session, expected, timeout=None):
    """Exact-match the server's whoami assertion before dispatch.

    expected is daemon_identity()-shaped ({auth_mode, principal});
    legacy maps to server auth_mode "admin" with principal None.
    Returns the assertion dict. Raises IdentityAssertionError on any
    mismatch, malformed scope, tool error, or transport failure --
    identity that cannot be established is never dispatched under."""
    want_mode = "principal" if expected["auth_mode"] == "principal" \
        else "admin"
    want_principal = expected["principal"]
    try:
        coro = session.call_tool("whoami", {})
        res = await (asyncio.wait_for(coro, timeout)
                     if timeout else coro)
        assertion = json.loads(_result_text(res))
    except IdentityAssertionError:
        raise
    except Exception as exc:
        raise IdentityAssertionError(
            "authenticated identity assertion unavailable "
            f"({type(exc).__name__}: {_sanitize(exc)}); refusing to "
            "dispatch (no fallback) -- deploy a server with whoami "
            "first, or fix the credential/identity configuration"
        ) from None
    def _scope_ok(value, *, admin):
        if admin:
            return value is None
        return (isinstance(value, list)
                and all(isinstance(v, str) and v for v in value))
    ok = (isinstance(assertion, dict)
          and assertion.get("auth_mode") == want_mode
          and assertion.get("principal") == want_principal
          and _scope_ok(assertion.get("send_to"),
                        admin=want_mode == "admin")
          and _scope_ok(assertion.get("act_as"),
                        admin=want_mode == "admin"))
    pinned = expected.get("expected_scope")
    if ok and pinned:
        for field, want in pinned.items():
            actual_scope = assertion.get(field)
            if (not isinstance(actual_scope, list)
                    or {v.strip().lower() for v in actual_scope}
                    != set(want)):
                ok = False
    if not ok:
        actual = assertion if isinstance(assertion, dict) else {}
        raise IdentityAssertionError(
            "authenticated identity mismatch: server authenticated "
            f"auth_mode={actual.get('auth_mode')!r} "
            f"principal={actual.get('principal')!r}, configured "
            f"auth_mode={want_mode!r} principal={want_principal!r}; "
            "refusing to dispatch (no fallback) -- the credential "
            "belongs to another principal or mode (stale env "
            "override?)")
    return assertion


class DaemonUnknownOutcome(Exception):
    """Request was sent but no reply: post/ack may have committed."""


class DaemonCallError(Exception):
    def __init__(self, message, unknown_outcome=False,
                 session_terminated=False, tool_error=False,
                 identity_mismatch=False):
        super().__init__(message)
        self.unknown_outcome = unknown_outcome
        self.session_terminated = session_terminated
        self.tool_error = tool_error
        # Authenticated-identity assertion failed before dispatch:
        # known non-execution, terminal, never retried (issue #12).
        self.identity_mismatch = identity_mismatch


class ToolError(RuntimeError):
    """MCP result.isError: tool executed and reported failure.

    Outcome is known (failure), so writes are never auto-retried.
    """


# ---------------------------------------------------------------- daemon core
@contextlib.asynccontextmanager
async def _default_session_factory(url, headers=None):
    # SDK-opt-in daemon factory; loopback still direct-only via
    # _mcp_session (Dot PR43 P1).
    async with _mcp_session(url, headers=headers) as s:
        yield s


class McpHttp404Error(RuntimeError):
    """MCP endpoint returned HTTP 404 for an attempted request.

    A 404 body (HTML, plain text, or JSON mentioning a session) is
    not proof the request was rejected before dispatch: a proxy or
    origin may have executed it and still answered 404. Callers must
    treat a write that met a 404 as OUTCOME UNKNOWN and never replay
    it; only idempotent reads may retry on a fresh session.
    """


# Back-compat alias; the old name implied non-execution, which a 404
# does not prove.
SessionTerminatedError = McpHttp404Error


def _parse_rpc_body(text, want_id):
    """Extract the JSON-RPC message with id==want_id from a JSON or
    SSE (text/event-stream) response body. Returns dict or None."""
    text = text.strip()
    if not text:
        return None
    candidates = []
    if text.startswith("{"):
        candidates = [text]
    else:
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                candidates.append(line[5:].strip())
    for cand in candidates:
        try:
            msg = json.loads(cand)
        except Exception:
            continue
        if isinstance(msg, dict) and msg.get("id") == want_id:
            return msg
    return None


class _Text:
    def __init__(self, text):
        self.text = text


class _Result:
    def __init__(self, text, is_error=False):
        self.content = [_Text(text)]
        self.isError = is_error


def _result_text(res):
    """Text of an MCP tool result; raises ToolError on isError.

    Works for the raw transport (_Result) and the SDK result object,
    both of which expose .isError and .content[0].text.
    """
    text = ""
    content = getattr(res, "content", None) or []
    if content:
        text = getattr(content[0], "text", "") or ""
    if getattr(res, "isError", False):
        raise ToolError(text or "mcp tool error (isError)")
    return text


class RawMcpSession:
    """Minimal streamable-HTTP MCP client: initialize once, then
    keep-alive JSON-RPC POSTs. Same initialize/call_tool surface the
    daemon core uses; returns content[0].text like the SDK."""

    def __init__(self, url, headers=None):
        self._url = url
        self._extra_headers = dict(headers or {})
        self._client = None
        self._session_id = None
        self._protocol = "2025-03-26"
        self._next_id = 0

    async def __aenter__(self):
        import httpx
        self._client = httpx.AsyncClient(
            # Loopback (dev cleartext) never transits a proxy.
            trust_env=not _is_loopback_host(
                urllib.parse.urlsplit(self._url).hostname),
            timeout=httpx.Timeout(30, read=300),
            limits=httpx.Limits(max_connections=5,
                                max_keepalive_connections=5,
                                keepalive_expiry=300))
        return self

    async def __aexit__(self, *exc):
        await self.aclose()

    async def aclose(self):
        if self._client is None:
            return
        client, self._client = self._client, None
        if self._session_id:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    client.delete(self._url, headers=self._headers()), 5)
        with contextlib.suppress(Exception):
            await client.aclose()

    def _headers(self):
        h = {"Accept": "application/json, text/event-stream",
             "Content-Type": "application/json",
             "MCP-Protocol-Version": self._protocol}
        h.update(self._extra_headers)
        if self._session_id:
            h["Mcp-Session-Id"] = self._session_id
        return h

    async def _rpc(self, method, params=None, notify=False):
        self._next_id += 1
        rid = None if notify else self._next_id
        payload = {"jsonrpc": "2.0", "method": method}
        if not notify:
            payload["id"] = rid
        if params is not None:
            payload["params"] = params
        async with self._client.stream(
                "POST", self._url, json=payload,
                headers=self._headers()) as resp:
            sid = resp.headers.get("mcp-session-id")
            if sid:
                self._session_id = sid
            if resp.status_code == 404:
                # No body inspection can prove non-execution (an
                # HTML/proxy/JSON "session" 404 may follow a commit),
                # so every 404 is the same signal: the attempted
                # request's outcome is unproven. DaemonCore retries
                # reads only; writes surface OUTCOME UNKNOWN.
                err_body = (await resp.aread()).decode(
                    "utf-8", "replace")
                raise McpHttp404Error(
                    "mcp HTTP 404 (execution not disproven): "
                    + _sanitize(err_body))
            if notify:
                await resp.aread()
                if resp.status_code >= 400:
                    raise RuntimeError(
                        f"mcp notify HTTP {resp.status_code}")
                return None
            body = ""
            lines = resp.aiter_lines().__aiter__()
            while True:
                try:
                    line = await lines.__anext__()
                except StopAsyncIteration:
                    break
                body += line + "\n"
                if _parse_rpc_body(body, rid) is not None:
                    # Drain to EOF briefly so httpx can reuse the TLS
                    # connection; abandoning the SSE stream here costs
                    # a fresh proxy+TLS handshake (~0.7s) next call.
                    try:
                        while True:
                            await asyncio.wait_for(
                                lines.__anext__(), 0.3)
                    except Exception:
                        pass
                    break
            if resp.status_code >= 400:
                raise RuntimeError(f"mcp HTTP {resp.status_code}: "
                                   f"{_sanitize(body)}")
        msg = _parse_rpc_body(body, rid)
        if msg is None:
            raise RuntimeError("mcp response missing matching id")
        if "error" in msg:
            err = msg["error"] or {}
            raise RuntimeError(f"mcp error {err.get('code')}: "
                               f"{_sanitize(err.get('message', ''))}")
        return msg.get("result") or {}

    async def initialize(self):
        result = await self._rpc("initialize", {
            "protocolVersion": self._protocol, "capabilities": {},
            "clientInfo": {"name": "mailbox-daemon", "version": "1"}})
        if result.get("protocolVersion"):
            self._protocol = result["protocolVersion"]
        await self._rpc("notifications/initialized", notify=True)
        return result

    async def call_tool(self, tool, args):
        result = await self._rpc("tools/call",
                                 {"name": tool, "arguments": args})
        content = result.get("content") or []
        text = None
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text = item.get("text", "")
                break
        if text is None:
            text = json.dumps(result)
        if result.get("isError"):
            raise ToolError(text or "mcp tool error (isError)")
        return _Result(text)


@contextlib.asynccontextmanager
async def _raw_session_factory(url, headers=None):
    async with RawMcpSession(url, headers=headers) as s:
        yield s


class SseWakeSubscriber:
    """Outbound SSE subscription (recipient=muse) feeding a wake file.

    Holds the in-memory secret only (never disk/argv/log). On each
    message event appends a deduped record to events.jsonl and rewrites
    latest.json in the daemon runtime dir (mode 600). Reconnects with
    capped exponential backoff; a server without SSE (404) degrades
    gracefully with a slow retry. Events are best-effort wake hints;
    list_inbox stays the source of truth."""

    def __init__(self, secret_provider, runtime_dir, recipient=None,
                 base_url=None,
                 transport=None, sleep=None, log_fn=None,
                 backoff_base=1.0, backoff_cap=60.0,
                 not_found_delay=120.0, path_compat=None,
                 on_auth_failed=None):
        self._secret_provider = secret_provider  # async () -> secret
        self._dir = Path(runtime_dir)
        # Principal secret subscribes only its own recipient; allow
        # MAILBOX_RECIPIENT so non-muse principals work bearer-only.
        self._recipient = (recipient or sse_recipient()).strip().lower()
        # Neon P2: secret-in-URL is explicit opt-in only
        # (MAILBOX_SECRET_PATH_COMPAT=1, mirroring the server flag);
        # default bearer-only so the secret never lands in proxy
        # access logs via an automatic fallback.
        self._path_compat = (
            os.environ.get("MAILBOX_SECRET_PATH_COMPAT") == "1"
            if path_compat is None else bool(path_compat))
        self._base_url = _validate_mailbox_base(
            _mailbox_base() if base_url is None else base_url)
        self._transport = transport or self._httpx_transport
        self._sleep = sleep  # async (seconds, stop_event) -> None
        self._log = log_fn or (lambda msg: None)
        self._backoff_base = backoff_base
        self._backoff_cap = backoff_cap
        self._not_found_delay = not_found_delay
        self.connected = False
        self.last_event_at = None
        self.last_connected_at = None
        self.auth_failed = None  # terminal HTTP 401/403 status, if any
        # Definitive auth rejection hook (Dot PR46 P2): in principal
        # mode SSE and MCP share one credential, so the daemon
        # invalidates its MCP session/assertion on this signal.
        self._on_auth_failed = on_auth_failed
        self._catchup_pending = False
        self.reconnects = 0
        self.events_seen = 0
        self._seen_ids = []
        self._seen_set = set()
        self._load_seen()

    # -- wake file -------------------------------------------------
    def _load_seen(self):
        try:
            lines = (self._dir / "events.jsonl").read_text().splitlines()
        except OSError:
            return
        for line in lines[-500:]:
            try:
                mid = json.loads(line).get("message_id")
            except ValueError:
                continue
            if isinstance(mid, str) and mid not in self._seen_set:
                self._seen_set.add(mid)
                self._seen_ids.append(mid)

    def _record(self, payload) -> bool:
        """Append one deduped wake record. True if newly recorded."""
        if not isinstance(payload, dict):
            return False
        mid = payload.get("message_id")
        if not isinstance(mid, str) or not mid or mid in self._seen_set:
            return False
        record = {"message_id": mid,
                  "recipient": payload.get("recipient"),
                  "sender": payload.get("sender"),
                  "created_at": payload.get("created_at"),
                  "received_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                  # First event after a reconnect: events may have
                  # been missed while down; consumer should catch up
                  # via list_inbox (source of truth), not trust wake.
                  "catchup_needed": self._catchup_pending,
                  "sse_reconnects": self.reconnects}
        _ensure_runtime(self._dir)
        events_path = self._dir / "events.jsonl"
        try:
            if events_path.stat().st_size > 1024 * 1024:
                os.replace(events_path, self._dir / "events.jsonl.1")
        except OSError:
            pass
        fd = os.open(events_path,
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(json.dumps(record) + "\n")
        self._write_latest(record)
        self._seen_set.add(mid)
        self._seen_ids.append(mid)
        if len(self._seen_ids) > 1000:  # bound dedupe memory
            for old in self._seen_ids[:500]:
                self._seen_set.discard(old)
            self._seen_ids = self._seen_ids[500:]
        self.events_seen += 1
        self.last_event_at = record["received_at"]
        self._catchup_pending = False
        return True

    def _write_latest(self, record):
        _ensure_runtime(self._dir)
        tmp = self._dir / "latest.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(record) + "\n")
        os.replace(tmp, self._dir / "latest.json")

    def _mark_reconnect_catchup(self):
        """Surface catchup in latest.json even if no message follows.

        P3 (Dot/Gemini PR5): catchup_pending was only written to
        latest.json by the next recorded message, so a quiet
        reconnect left a stale catchup_needed=false on disk and a
        file-watching consumer never learned it should list_inbox.
        Preserve the last message record when one exists; otherwise
        write an explicit marker with message_id=None. Best-effort:
        a marker write failure must not kill the stream (status()
        still carries sse_catchup_needed)."""
        record = None
        try:
            parsed = json.loads(
                (self._dir / "latest.json").read_text())
            if isinstance(parsed, dict):
                record = parsed
        except (OSError, ValueError):
            record = None
        if record is None:
            record = {"message_id": None,
                      "recipient": self._recipient,
                      "sender": None,
                      "created_at": None,
                      "received_at": None}
        record["catchup_needed"] = True
        record["sse_reconnects"] = self.reconnects
        record["reconnected_at"] = time.strftime(
            "%Y-%m-%dT%H:%M:%S%z")
        try:
            self._write_latest(record)
        except OSError as exc:
            self._log("sse catchup marker write failed "
                      f"{type(exc).__name__}")

    def handle_event(self, event_name, data_text) -> bool:
        if event_name != "message":
            return False
        try:
            payload = json.loads(data_text)
        except ValueError:
            return False
        return self._record(payload)

    def status(self):
        return {"sse_connected": self.connected,
                "sse_last_event_at": self.last_event_at,
                "sse_last_connected_at": self.last_connected_at,
                "sse_auth_failed": self.auth_failed,
                "sse_catchup_needed": self._catchup_pending,
                "sse_reconnects": self.reconnects,
                "sse_events_seen": self.events_seen}

    # -- transport -------------------------------------------------
    @contextlib.asynccontextmanager
    async def _httpx_transport(self, url, headers=None):
        import httpx
        hdrs = {"Accept": "text/event-stream"}
        hdrs.update(headers or {})
        async with httpx.AsyncClient(
                trust_env=not _is_loopback_host(
                    urllib.parse.urlsplit(url).hostname),
                timeout=httpx.Timeout(15, read=90)) as client:
            async with client.stream("GET", url, headers=hdrs) as resp:
                yield resp.status_code, resp.aiter_lines()

    async def _wait(self, seconds, stop_event):
        if self._sleep is not None:
            await self._sleep(seconds, stop_event)
            return
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop_event.wait(), seconds)

    async def run(self, stop_event):
        backoff = self._backoff_base
        iteration = 0
        while not stop_event.is_set():
            iteration += 1
            secret_value = None
            slow_waited = False
            try:
                secret_value = await self._secret_provider()
                modes = [
                    (f"{self._base_url}/events/stream"
                     f"?recipient={self._recipient}",
                     {"Authorization": f"Bearer {secret_value}"}),
                ]
                if self._path_compat:
                    modes.append(
                        (f"{self._base_url}/{secret_value}"
                         f"/events/stream?recipient={self._recipient}",
                         {}))
                last_status = None
                for mode_index, (url, hdrs) in enumerate(modes):
                    async with self._transport(url, hdrs) as (status, lines):
                        last_status = status
                        # Fallback to secret-in-URL only on 404
                        # (old server without bearer route) and only
                        # when path-compat was explicitly opted in;
                        # 401/403 are auth verdicts, never masked by
                        # putting the secret in the URL.
                        if status == 404 \
                                and mode_index + 1 < len(modes):
                            continue
                        if status == 404:
                            self.connected = False
                            self._log("sse not available (404); "
                                      "slow retry")
                            await self._wait(self._not_found_delay,
                                             stop_event)
                            slow_waited = True
                            break
                        if status in (401, 403):
                            # Auth verdict on the principal secret /
                            # recipient pair: retrying the same cached
                            # credential cannot succeed, and falling
                            # back to secret-in-URL is forbidden (Neon
                            # P2). Terminal until daemon restart with
                            # a fixed secret; polling continues.
                            self.connected = False
                            self.auth_failed = status
                            if self._on_auth_failed is not None:
                                with contextlib.suppress(Exception):
                                    self._on_auth_failed(status)
                            self._log(
                                f"sse auth failed HTTP {status}; not "
                                "retrying (principal secret/recipient "
                                "mismatch), polling continues")
                            return
                        if status != 200:
                            raise RuntimeError(f"sse HTTP {status}")
                        self.connected = True
                        self.last_connected_at = time.strftime(
                            "%Y-%m-%dT%H:%M:%S%z")
                        if iteration > 1:
                            self.reconnects += 1
                            self._catchup_pending = True
                            self._mark_reconnect_catchup()
                        self._log("sse connected")
                        event_name, data_lines = None, []
                        healthy = False
                        async for line in lines:
                            if stop_event.is_set():
                                break
                            if line.startswith(":"):
                                # Heartbeat proves the stream is really
                                # alive; the initial ready line alone
                                # does not reset backoff (a proxy that
                                # drops right after ready must not pin
                                # retries at the base delay).
                                if not healthy:
                                    healthy = True
                                    backoff = self._backoff_base
                                continue  # heartbeat comment
                            if line.startswith("event:"):
                                event_name = line[6:].strip()
                            elif line.startswith("data:"):
                                data_lines.append(line[5:].strip())
                            elif line == "":
                                if data_lines:
                                    if event_name == "message" \
                                            and not healthy:
                                        healthy = True
                                        backoff = self._backoff_base
                                    self.handle_event(
                                        event_name,
                                        "\n".join(data_lines))
                                event_name, data_lines = None, []
                        break
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._log("sse error "
                          f"{type(exc).__name__}: "
                          f"{_sanitize(exc, secret_value)}")
            finally:
                self.connected = False
            if stop_event.is_set():
                break
            if not slow_waited:
                await self._wait(backoff, stop_event)
                backoff = min(self._backoff_cap, backoff * 2)


class DaemonCore:
    """One secret fetch, one reused MCP session, serialized calls."""

    def __init__(self, secret_provider=fetch_secret, session_factory=None,
                 log_fn=None, call_timeout=None, list_timeout=None,
                 sse_secret_provider=None, mcp_principal=None,
                 principal_identity=None):
        self._secret_provider = secret_provider
        # Opt-in Bearer-principal MCP session (MAILBOX_MCP_PRINCIPAL=1);
        # default legacy admin secret-path, unchanged behaviour.
        self._mcp_principal = (mcp_principal_mode()
                               if mcp_principal is None
                               else bool(mcp_principal))
        # Auth identity bound at start; dispatch refuses any request
        # whose identity differs (warm-daemon mode/principal reuse
        # must never widen or shift scope). Name only, no credential.
        self._identity = daemon_identity(self._mcp_principal,
                                         principal_identity)
        # SSE bearer = recipient principal secret, a DIFFERENT
        # credential from the MCP admin path secret above.
        self._sse_secret_provider = (sse_secret_provider
                                     or fetch_principal_secret)
        if session_factory is not None:
            self._session_factory = session_factory
        elif os.environ.get("MAILBOX_DAEMON_SDK") == "1":
            self._session_factory = _default_session_factory
        else:
            self._session_factory = _raw_session_factory
        self._log = log_fn or (lambda msg: None)
        self._call_timeout = MCP_TIMEOUT if call_timeout is None else call_timeout
        self._list_timeout = LIST_TIMEOUT if list_timeout is None else list_timeout
        self._secret = None
        self._session_secret = None
        self._sse_secrets = {}  # recipient -> principal secret, memory only
        self._sse_secret_lock = asyncio.Lock()
        self.sse_secret_fetch_count = 0
        self.ssh_fetch_count = 0
        self.session_inits = 0
        self.reconnects = 0
        self.calls = 0
        self.started_at = time.time()
        self._session = None
        self._stack = None
        self._verified_identity = None  # server whoami assertion
        # Set synchronously on SSE auth rejection (principal mode):
        # the existing session/assertion is unusable from this
        # instant, before async cleanup runs (Dot PR46 R2 P2).
        self._identity_invalidated = False
        # Bumped on every invalidation; a dispatch captures it at
        # entry and must still match after session setup, so an
        # invalidation landing mid-initialize also blocks dispatch
        # (Dot PR46 R3 P2: guard covers setup -> dispatch).
        self._identity_generation = 0
        self._lock = asyncio.Lock()
        self._secret_lock = asyncio.Lock()
        self._last_ok = 0.0
        self.warmup_done = False
        self.sse = None  # SseWakeSubscriber, attached by serve_daemon

    async def ensure_secret(self):
        async with self._secret_lock:
            if self._secret is None:
                self.ssh_fetch_count += 1
                self._secret = await asyncio.to_thread(
                    self._secret_provider)
                self._log(f"ssh_fetch_ok count={self.ssh_fetch_count}")
            return self._secret

    async def ensure_sse_secret(self, recipient=None):
        recipient = (recipient or sse_recipient()).strip().lower()
        async with self._sse_secret_lock:
            if recipient not in self._sse_secrets:
                self.sse_secret_fetch_count += 1
                self._sse_secrets[recipient] = await asyncio.to_thread(
                    self._sse_secret_provider, recipient)
                self._log(f"sse_secret_ok recipient={recipient} "
                          f"count={self.sse_secret_fetch_count}")
            return self._sse_secrets[recipient]

    async def ensure_session(self):
        if self._session is not None:
            return self._session
        if self._mcp_principal:
            # Same cached principal secret as SSE; no admin fetch, no
            # secret in URL, no fallback if this fails. Principal is
            # the identity bound at start, not re-read from env.
            sec = await self.ensure_sse_secret(
                self._identity["principal"])
            url = f"{self._identity['origin']}/mcp"
            factory_ctx = self._session_factory(
                url, headers={"Authorization": f"Bearer {sec}"})
        else:
            sec = await self.ensure_secret()
            url = f"{self._identity['origin']}/{sec}/mcp"
            factory_ctx = self._session_factory(url)
        self._session_secret = sec  # for error sanitizing only
        stack = contextlib.AsyncExitStack()
        try:
            session = await asyncio.wait_for(
                stack.enter_async_context(factory_ctx),
                self._call_timeout)
            await asyncio.wait_for(session.initialize(), self._call_timeout)
            # Server-derived identity must exact-match the identity
            # bound at start before ANY dispatch on this session
            # (issue #12): a stale override for another principal
            # dies here, not after a get/ack under the wrong inbox.
            self._verified_identity = await _verify_session_identity(
                session, self._identity, timeout=self._call_timeout)
        except Exception:
            self._verified_identity = None
            await stack.aclose()
            raise
        self._stack, self._session = stack, session
        self.session_inits += 1
        self._last_ok = time.time()
        self._log(f"session_init ok inits={self.session_inits}")
        return session

    async def close_session(self):
        self._session = None
        self._verified_identity = None
        if self._stack is not None:
            stack, self._stack = self._stack, None
            with contextlib.suppress(Exception):
                await asyncio.wait_for(stack.aclose(), 10)

    def _timeout_for(self, tool):
        return self._list_timeout if tool == "list_inbox" else self._call_timeout

    async def _call_raw(self, tool, args):
        """Caller holds the lock. Raises DaemonCallError with sent flag."""
        def _invalidated():
            return DaemonCallError(
                "authenticated identity invalidated by SSE auth "
                "rejection on the shared principal credential; "
                "refusing to dispatch until cleanup + re-"
                "verification complete (no fallback)",
                unknown_outcome=False, identity_mismatch=True)
        if self._identity_invalidated:
            # Cleanup pending: rejected assertion must not dispatch.
            raise _invalidated()
        generation = self._identity_generation
        try:
            session = await self.ensure_session()
        except IdentityAssertionError as exc:
            raise DaemonCallError(
                _sanitize(exc, self._session_secret or self._secret),
                unknown_outcome=False, identity_mismatch=True)
        except Exception as exc:
            raise DaemonCallError(
                f"{type(exc).__name__}: {_sanitize(exc, self._session_secret or self._secret)}",
                unknown_outcome=False)
        if (self._identity_invalidated
                or generation != self._identity_generation):
            # Invalidation landed during session setup/verification:
            # this operation has not dispatched yet and must not.
            raise _invalidated()
        try:
            res = await asyncio.wait_for(
                session.call_tool(tool, args), self._timeout_for(tool))
            text = _result_text(res)  # SDK path: isError -> ToolError
        except ToolError as exc:
            # Tool executed and reported failure: known outcome,
            # never auto-retry a write.
            raise DaemonCallError(
                f"tool error: {_sanitize(exc, self._session_secret or self._secret)}",
                unknown_outcome=False, tool_error=True)
        except McpHttp404Error as exc:
            # 404 after an attempted call proves nothing about
            # execution. Reads may retry on a fresh session; a write
            # is OUTCOME UNKNOWN and must never be replayed.
            is_read = tool in READ_TOOLS
            raise DaemonCallError(str(exc), unknown_outcome=not is_read,
                                  session_terminated=is_read)
        except Exception as exc:
            raise DaemonCallError(
                f"{type(exc).__name__}: {_sanitize(exc, self._session_secret or self._secret)}",
                unknown_outcome=tool not in READ_TOOLS)
        self.calls += 1
        self._last_ok = time.time()
        return text

    async def call(self, tool, args):
        async with self._lock:
            # A write after long idle first probes with a safe read so a
            # dead session is replaced before the write is ever sent.
            if (tool not in READ_TOOLS and self._session is not None
                    and time.time() - self._last_ok > 120):
                try:
                    await self._call_raw("ping", {})
                except DaemonCallError:
                    await self.close_session()
                    self.reconnects += 1
            attempts = 2  # 2nd attempt is for idempotent reads only
            for attempt in range(attempts):
                t0 = time.time()
                try:
                    out = await self._call_raw(tool, args)
                    self._log(f"call tool={tool} ok "
                              f"ms={int((time.time()-t0)*1000)}")
                    return out
                except DaemonCallError as exc:
                    self._log(f"call tool={tool} error "
                              f"unknown={exc.unknown_outcome} "
                              f"ms={int((time.time()-t0)*1000)}")
                    await self.close_session()
                    # Never replay a write: no error signal (404
                    # included) proves it did not commit.
                    retryable = (not exc.tool_error
                                 and not exc.identity_mismatch
                                 and tool in READ_TOOLS)
                    if retryable and attempt + 1 < attempts:
                        self.reconnects += 1
                        continue
                    raise

    async def list_read_count(self, recipient):
        async with self._lock:
            for attempt in range(2):
                try:
                    out = await self._call_raw(
                        "list_inbox",
                        {"recipient": recipient, "unread_only": True,
                   "include_body": False, "limit": 1000,
                   "newest_first": True})
                    total = None
                    if json.loads(out) == []:
                        out2 = await self._call_raw(
                            "list_inbox",
                            {"recipient": recipient, "unread_only": False,
                       "include_body": False, "limit": 1000})
                        total = len(json.loads(out2))
                    self._log("call tool=list_read_count ok")
                    return out, total
                except DaemonCallError as exc:
                    await self.close_session()
                    if attempt == 0 and not exc.identity_mismatch:
                        self.reconnects += 1
                        continue
                    raise

    def _sse_auth_failed(self, status):
        """SSE definitive auth rejection (Dot PR46 P2). Principal
        mode shares one credential between SSE and MCP: invalidate
        the MCP session + verified assertion and drop the cached
        secret, so the next dispatch re-fetches, re-initializes and
        re-verifies whoami before sending anything. Legacy admin MCP
        uses a different credential from SSE: leave it alone."""
        if not self._mcp_principal:
            return
        self._identity_invalidated = True  # immediate, pre-cleanup
        self._identity_generation += 1
        async def _invalidate():
            async with self._lock:
                await self.close_session()
                async with self._sse_secret_lock:
                    self._sse_secrets.pop(
                        self._identity["principal"], None)
                self._identity_invalidated = False
                self._log(f"mcp session invalidated: sse auth "
                          f"failed HTTP {status} on shared "
                          f"principal credential; next dispatch "
                          f"re-verifies identity")
        asyncio.get_running_loop().create_task(_invalidate())

    def identity(self):
        return dict(self._identity)

    def status(self):
        st = {"ok": True, "pid": os.getpid(),
              "auth_mode": self._identity["auth_mode"],
              "principal": self._identity["principal"],
              "origin": self._identity["origin"],
              "identity_protocol": self._identity["identity_protocol"],
              "expected_scope": self._identity["expected_scope"],
              "uptime_s": round(time.time() - self.started_at, 1),
              "ssh_fetch_count": self.ssh_fetch_count,
              "session_connected": self._session is not None,
              "server_auth_mode": (self._verified_identity or {}
                                   ).get("auth_mode"),
              "server_principal": (self._verified_identity or {}
                                   ).get("principal"),
              "session_inits": self.session_inits,
              "reconnects": self.reconnects, "calls": self.calls,
              "transport": "unix",
              "warmup_done": self.warmup_done}
        if self.sse is not None:
            st.update(self.sse.status())
        else:
            st.update({"sse_connected": False, "sse_last_event_at": None,
                       "sse_last_connected_at": None,
                       "sse_auth_failed": None,
                       "sse_catchup_needed": False,
                       "sse_reconnects": 0, "sse_events_seen": 0})
        return st


def _uid_authorized(uid) -> bool:
    return uid is not None and uid == os.getuid()


def _peer_uid(sock):
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                               struct.calcsize("iII"))
        _pid, uid, _gid = struct.unpack("iII", data)
        return uid
    except Exception:
        return None


async def serve_daemon(d=None, core=None):
    d = _ensure_runtime(Path(d) if d else runtime_dir())
    sock_path = d / "daemon.sock"
    core = core or DaemonCore(log_fn=lambda m: _log(d, m))
    stop_event = asyncio.Event()

    async def handle(reader, writer):
        try:
            peer = writer.get_extra_info("socket")
            uid = _peer_uid(peer) if peer is not None else None
            if uid is not None and not _uid_authorized(uid):
                writer.write(b'{"ok":false,"error":"forbidden"}\n')
                await writer.drain()
                return
            line = await asyncio.wait_for(reader.readline(), 120)
            if not line:
                return
            if not line.endswith(b"\n"):
                # EOF without trailing newline: a complete-looking
                # JSON body here may be a truncated send. Never
                # parse/dispatch it (write outcome must stay provable).
                writer.write(b'{"ok":false,"error":"unterminated '
                             b'request line","unknown_outcome":false}\n')
                await writer.drain()
                return
            req = json.loads(line)
            op = req.get("op")
            if op == "status":
                resp = core.status()
            elif op == "stop":
                resp = {"ok": True, "stopping": True}
                writer.write((json.dumps(resp) + "\n").encode())
                await writer.drain()
                stop_event.set()
                return
            elif op in ("call", "list_read_count") \
                    and req.get("identity") != core.identity():
                # Enforced at dispatch (not only client status check)
                # so a daemon swapped between status and call can
                # never execute under the wrong auth scope. Missing
                # identity (old client) is refused too. No tool call.
                ident = core.identity()
                resp = {"ok": False,
                        "error": "daemon auth identity mismatch: "
                                 f"running auth_mode={ident['auth_mode']!r} "
                                 f"principal={ident['principal']!r}; "
                                 "refusing to dispatch -- run "
                                 "daemon-restart with matching "
                                 "MAILBOX_MCP_PRINCIPAL/MAILBOX_RECIPIENT",
                        "unknown_outcome": False,
                        "auth_mode": ident["auth_mode"],
                        "principal": ident["principal"]}
            elif op == "call":
                try:
                    result = await core.call(req["tool"], req.get("args") or {})
                    resp = {"ok": True, "result": result}
                except DaemonCallError as exc:
                    resp = {"ok": False, "error": str(exc),
                            "unknown_outcome": exc.unknown_outcome,
                            "identity_mismatch": exc.identity_mismatch}
            elif op == "list_read_count":
                try:
                    out, total = await core.list_read_count(req["recipient"])
                    resp = {"ok": True, "result": out, "total": total}
                except DaemonCallError as exc:
                    resp = {"ok": False, "error": str(exc),
                            "unknown_outcome": False,
                            "identity_mismatch": exc.identity_mismatch}
            else:
                resp = {"ok": False, "error": "unknown op"}
            writer.write((json.dumps(resp) + "\n").encode())
            await writer.drain()
        except Exception as exc:
            _log(d, f"handle error {type(exc).__name__}")
            with contextlib.suppress(Exception):
                writer.write((json.dumps(
                    {"ok": False,
                     "error": f"{type(exc).__name__}: {_sanitize(exc)}",
                     "unknown_outcome": True}) + "\n").encode())
                await writer.drain()
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    if sock_path.exists():
        # Refuse to steal a live daemon's socket; clear a stale one.
        try:
            existing = _send_request({"op": "status"}, d=d, timeout=2)
            ident = core.identity()
            _log(d, "start refused: daemon already running "
                    f"existing auth_mode={existing.get('auth_mode')!r} "
                    f"principal={existing.get('principal')!r} "
                    f"requested auth_mode={ident['auth_mode']!r} "
                    f"principal={ident['principal']!r}")
            return 0
        except DaemonUnavailable:
            sock_path.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(handle, path=str(sock_path),
                                             limit=MAX_LINE)
    os.chmod(sock_path, 0o600)
    sock_inode = sock_path.stat().st_ino
    pid_path = d / "daemon.pid"
    fd = os.open(pid_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(str(os.getpid()))
    _ident = core.identity()
    _log(d, f"daemon start pid={os.getpid()} "
            f"auth_mode={_ident['auth_mode']} "
            f"principal={_ident['principal']}")
    # SSH secret fetch once at startup + warm session (best effort: a
    # failed warm-up is retried on first call, secret stays cached).
    try:
        async with core._lock:
            await core.ensure_session()
    except Exception as exc:
        _log(d, f"warmup failed {type(exc).__name__} "
                f"ssh_fetch_count={core.ssh_fetch_count}")
    finally:
        core.warmup_done = True
    # SSE wake subscription (best-effort; MAILBOX_DAEMON_SSE=0 disables).
    sse_task = None
    if os.environ.get("MAILBOX_DAEMON_SSE") != "0":
        if core.sse is None:
            # SSE subscribes as the identity bound at daemon start,
            # never a re-read env value (issue #12).
            recipient = core.identity()["principal"] or sse_recipient()
            core.sse = SseWakeSubscriber(
                lambda: core.ensure_sse_secret(recipient), d,
                recipient=recipient,
                base_url=core.identity()["origin"],
                log_fn=lambda m: _log(d, m),
                on_auth_failed=core._sse_auth_failed)
        sse_task = asyncio.create_task(core.sse.run(stop_event))
    try:
        await stop_event.wait()
    finally:
        if sse_task is not None:
            sse_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await sse_task
        server.close()
        with contextlib.suppress(Exception):
            await server.wait_closed()
        async with core._lock:  # let any in-flight call finish first
            await core.close_session()
        # A successor daemon may already own the socket/pid paths;
        # never unlink theirs (stop/start race).
        with contextlib.suppress(Exception):
            if sock_path.stat().st_ino == sock_inode:
                sock_path.unlink(missing_ok=True)
        with contextlib.suppress(Exception):
            if pid_path.read_text().strip() == str(os.getpid()):
                pid_path.unlink(missing_ok=True)
        _log(d, "daemon stop")
    return 0


# -------------------------------------------------------------------- client
def _send_request(req, d=None, timeout=90):
    d = Path(d) if d else runtime_dir()
    sock_path = d / "daemon.sock"
    payload = (json.dumps(req) + "\n").encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock_path))
    except OSError as exc:
        s.close()
        raise DaemonUnavailable(f"daemon connect failed: {exc}")
    try:
        s.sendall(payload)
    except OSError as exc:
        s.close()
        # Post-connect send error: bytes may have reached the daemon
        # (sendall can fail after a partial/complete write). For a
        # write tool the outcome is UNKNOWN and direct fallback is
        # forbidden; reads/status may safely fall back.
        if req.get("op") == "call" and req.get("tool") not in READ_TOOLS:
            raise DaemonUnknownOutcome(
                f"daemon send failed after connect ({exc}); "
                "write outcome unknown")
        raise DaemonUnavailable(f"daemon send failed: {exc}")
    try:
        with s.makefile("rb") as f:
            line = f.readline()
    except (OSError, socket.timeout) as exc:
        raise DaemonUnknownOutcome(
            f"daemon reply lost ({type(exc).__name__}); outcome unknown")
    finally:
        s.close()
    if not line:
        raise DaemonUnknownOutcome("daemon closed without reply; "
                                   "outcome unknown")
    # A truncated/malformed reply after the request was sent proves
    # nothing: the daemon may have committed a write and died (or
    # been cut off) mid-reply. Require a newline-terminated, valid
    # JSON envelope; anything else is OUTCOME UNKNOWN, never a
    # parse error that could fall back to a direct replay.
    if not line.endswith(b"\n"):
        raise DaemonUnknownOutcome(
            "daemon reply truncated (no trailing newline); "
            "outcome unknown")
    try:
        resp = json.loads(line)
    except Exception:
        raise DaemonUnknownOutcome(
            "daemon reply malformed (not valid JSON); "
            "outcome unknown")
    if not isinstance(resp, dict) or not isinstance(resp.get("ok"), bool):
        raise DaemonUnknownOutcome(
            "daemon reply malformed (no ok envelope); "
            "outcome unknown")
    return resp


def _daemon_status(d=None, timeout=3):
    return _send_request({"op": "status"}, d=d, timeout=timeout)


def ensure_daemon(d=None, spawn_cmd=None, timeout=60):
    """Auto-start race-safely; returns status dict. A warm daemon
    whose auth identity differs (incl. old daemon with none) raises
    DaemonIdentityMismatch fail-closed -- never reused/fallen back."""
    d = _ensure_runtime(Path(d) if d else runtime_dir())
    try:
        return _check_daemon_identity(_daemon_status(d))
    except (DaemonUnavailable, DaemonUnknownOutcome):
        pass
    lock_fd = os.open(d / "daemon.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.time() + timeout
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                try:
                    return _check_daemon_identity(_daemon_status(d))
                except (DaemonUnavailable, DaemonUnknownOutcome):
                    if time.time() > deadline:
                        raise DaemonUnavailable("daemon start lock timeout")
                    time.sleep(0.1)
        try:
            # another CLI won the race; identity must still match
            return _check_daemon_identity(_daemon_status(d))
        except (DaemonUnavailable, DaemonUnknownOutcome):
            pass
        (d / "daemon.sock").unlink(missing_ok=True)  # stale socket
        cmd = spawn_cmd or [sys.executable,
                            os.path.abspath(__file__), "_daemon"]
        env = dict(os.environ)
        env["MAILBOX_DAEMON_DIR"] = str(d)
        err = open(d / "daemon.stderr.log", "ab", buffering=0)
        os.chmod(d / "daemon.stderr.log", 0o600)
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err,
                                stderr=err, start_new_session=True,
                                close_fds=True, env=env,
                                cwd=os.path.dirname(os.path.abspath(__file__)))
        err.close()
        _SPAWNED.append(proc)
        spawn_at = time.time()
        respawned = False
        while time.time() < deadline:
            try:
                st = _check_daemon_identity(_daemon_status(d))
                if st.get("warmup_done", True):
                    return st
            except (DaemonUnavailable, DaemonUnknownOutcome):
                if proc.poll() is not None:
                    raise DaemonUnavailable(
                        f"daemon exited early rc={proc.returncode}; "
                        f"see {d}/daemon.stderr.log")
                if (not respawned and time.time() - spawn_at > 15
                        and not (d / "daemon.sock").exists()):
                    # Socket vanished under a live daemon (stop race in
                    # an older daemon): spawn one replacement to rebind.
                    respawned = True
                    err = open(d / "daemon.stderr.log", "ab", buffering=0)
                    proc = subprocess.Popen(
                        cmd, stdin=subprocess.DEVNULL, stdout=err,
                        stderr=err, start_new_session=True, close_fds=True,
                        env=env,
                        cwd=os.path.dirname(os.path.abspath(__file__)))
                    err.close()
                    _SPAWNED.append(proc)
                    spawn_at = time.time()
                time.sleep(0.1)
        raise DaemonUnavailable("daemon start timeout")
    finally:
        with contextlib.suppress(Exception):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def daemon_request(req, d=None, spawn_cmd=None):
    """Send one request, auto-starting / recovering the daemon once for
    reads. Writes are never resent once sent."""
    tool = req.get("tool")
    is_read = req.get("op") == "list_read_count" or tool in READ_TOOLS
    wait = max(90.0, LIST_TIMEOUT * 3)
    # Identity rides the request itself; daemon enforces it at
    # dispatch, closing the status-to-call swap race.
    req = {**req, "identity": daemon_identity()}
    ensure_daemon(d=d, spawn_cmd=spawn_cmd)
    try:
        return _send_request(req, d=d, timeout=wait)
    except DaemonUnknownOutcome:
        if not is_read:
            raise
        # Read reply lost (daemon died?): restart once and retry read.
        ensure_daemon(d=d, spawn_cmd=spawn_cmd)
        return _send_request(req, d=d, timeout=wait)


def _daemon_result(resp):
    if resp.get("ok"):
        return resp
    msg = _sanitize(resp.get("error", "daemon error"))
    if resp.get("unknown_outcome"):
        msg += ("; OUTCOME UNKNOWN - the write may have committed, "
                "do not retry blindly; verify with list first")
    raise RuntimeError(msg)


def call_via_daemon(tool, args):
    return _daemon_result(
        daemon_request({"op": "call", "tool": tool, "args": args}))["result"]


def list_via_daemon(recipient):
    resp = _daemon_result(daemon_request(
        {"op": "list_read_count", "recipient": recipient}))
    return resp["result"], resp.get("total")


# ------------------------------------------------------------- file transfer
# Bytes stream directly between this CLI process and the mailbox HTTP
# file endpoints; the daemon/MCP only ever see metadata + tokens.
# Tokens are held in memory only, never printed or logged.
FILE_TIMEOUT = float(os.environ.get("MAILBOX_FILE_TIMEOUT", "600"))

def _base_url():
    # Same trusted origin as MCP/SSE (issue #13), validated.
    return _mailbox_base()

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def _proxy_for(scheme, host):
    """Honor *_proxy/no_proxy env like urllib did (http.client does
    not). Returns urlsplit of proxy or None for direct."""
    if _is_loopback_host(host):
        # Credential-bearing loopback traffic is direct-only, even
        # if NO_PROXY was edited after import (Dot PR43 P1).
        return None
    no_proxy = (os.environ.get("no_proxy")
                or os.environ.get("NO_PROXY") or "")
    host_l = (host or "").lower()
    for entry in no_proxy.split(","):
        entry = entry.strip().lower().lstrip(".")
        if not entry:
            continue
        if entry == "*" or host_l == entry or host_l.endswith("." + entry):
            return None
    raw = (os.environ.get(f"{scheme}_proxy")
           or os.environ.get(f"{scheme.upper()}_PROXY")
           or os.environ.get("all_proxy")
           or os.environ.get("ALL_PROXY") or "")
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    proxy = urllib.parse.urlsplit(raw)
    if not proxy.hostname:
        raise RuntimeError("invalid proxy configuration")
    # Only an explicit HTTP proxy is supported, independent of the
    # destination scheme. https/socks/other proxy schemes are
    # rejected here, before any socket is opened or proxy auth is
    # constructed/sent, and never silently fall back to direct:
    # treating an https:// proxy as a plain CONNECT endpoint would
    # downgrade proxy TLS and expose Proxy-Authorization in clear
    # (Dot PR8 R2 P1). Operators needing TLS-to-proxy or SOCKS
    # must use a local HTTP proxy endpoint instead.
    if proxy.scheme.lower() != "http":
        raise RuntimeError(
            f"unsupported proxy scheme {proxy.scheme!r}; "
            "only http:// proxies are supported")
    return proxy

class _HttpStreamResponse:
    """Minimal streaming response wrapper (read/status/context mgr)."""
    def __init__(self, conn, resp):
        self._conn, self._resp = conn, resp
        self.status = resp.status
    def read(self, n=-1):
        return self._resp.read(n)
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        self._conn.close()
        return False

def _http_stream(method, path, token, *, body_file=None, size=None,
                 extra_headers=None):
    # http.client, not urllib.request: urllib forces
    # "Connection: close", and live smoke 2026-12-26 showed the
    # public proxy/Traefik path truncating FileResponse downloads
    # under Connection:close (IncompleteRead 2372/5930 of 10400,
    # consistent) while raw http.client/curl delivered byte-exact.
    base = _validate_mailbox_base(_base_url())
    parts = urllib.parse.urlsplit(base)
    conn_cls = (http.client.HTTPSConnection if parts.scheme == "https"
                else http.client.HTTPConnection)
    # Cleartext exists only as loopback dev transport: force direct,
    # never a proxy intermediary (Dot PR43 P1).
    proxy = (None if parts.scheme == "http"
             else _proxy_for(parts.scheme, parts.hostname))
    if proxy is not None:
        conn = conn_cls(proxy.hostname, proxy.port or 80,
                        timeout=FILE_TIMEOUT)
        if parts.scheme == "https":
            tunnel_headers = {}
            if proxy.username:
                import base64 as _b64
                cred = urllib.parse.unquote(proxy.username)
                if proxy.password:
                    cred += ":" + urllib.parse.unquote(proxy.password)
                tunnel_headers["Proxy-Authorization"] = (
                    "Basic " + _b64.b64encode(cred.encode()).decode())
            conn.set_tunnel(parts.hostname, parts.port or 443,
                            headers=tunnel_headers)
    else:
        conn = conn_cls(parts.hostname, parts.port, timeout=FILE_TIMEOUT)
    headers = {"Authorization": "Bearer " + token}
    if size is not None:
        headers["Content-Length"] = str(size)
    if extra_headers:
        headers.update(extra_headers)
    full_path = (parts.path.rstrip("/") + path) or "/"
    if proxy is not None and parts.scheme == "http":
        # Plain-HTTP proxying uses absolute-form request target.
        full_path = base + path
        if proxy.username:
            import base64 as _b64
            cred = urllib.parse.unquote(proxy.username)
            if proxy.password:
                cred += ":" + urllib.parse.unquote(proxy.password)
            headers["Proxy-Authorization"] = (
                "Basic " + _b64.b64encode(cred.encode()).decode())
    try:
        conn.request(method, full_path, body=body_file, headers=headers)
        resp = conn.getresponse()
    except BaseException:
        conn.close()
        raise
    if resp.status >= 400:
        try:
            resp.read(4096)
        except Exception:
            pass
        conn.close()
        raise RuntimeError(f"file HTTP {resp.status}")
    return _HttpStreamResponse(conn, resp)

def send_file(a, direct):
    path = Path(a.path)
    size = path.stat().st_size
    sha = _sha256_file(path)
    created = json.loads(_run_call("create_file_upload", {
        # Legacy-admin transport has no principal: sender must be
        # explicit (same normalized value post_message uses) or the
        # server rejects empty effective sender with 403. Principal
        # transport still enforces sender == principal server-side.
        "sender": a.sender.strip().lower(),
        "recipient": a.recipient.strip().lower(),
        "filename": a.filename or path.name, "size": size,
        "sha256": sha}, direct))
    if created.get("status") != "pending":
        raise RuntimeError("create_file_upload: "
                           + json.dumps({k: v for k, v in created.items()
                                         if "token" not in k}))
    with open(path, "rb") as fh:
        with _http_stream("PUT", created["upload_path"],
                          created["upload_token"], body_file=fh,
                          size=size) as resp:
            uploaded = json.loads(resp.read().decode())
    if uploaded.get("status") != "ready" or uploaded.get("sha256") != sha:
        raise RuntimeError("upload did not verify ready")
    if a.body:
        body = a.body
    elif a.body_file:
        with open(a.body_file) as fh:
            body = fh.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise RuntimeError(
                f"body file too large; file uploaded ready as "
                f"{created['file_id']} (attach manually before expiry)")
    else:
        body = (f"File attached: {created['filename']} "
                f"({size} bytes, sha256 {sha})")
    try:
        posted = json.loads(_run_call("post_message", {
            "sender": a.sender.strip().lower(),
            "recipient": a.recipient.strip().lower(),
            "subject": a.subject, "body": body,
            "attachment_ids": [created["file_id"]]}, direct))
    except Exception as exc:
        # Upload is ready but unattached until TTL expiry; surface
        # the file_id (never the token) so it can be attached by a
        # manual post_message instead of becoming a silent orphan.
        raise RuntimeError(
            f"post_message failed after upload; file_id="
            f"{created['file_id']} ready unattached: "
            f"{_sanitize(exc)}") from exc
    if posted.get("status") not in ("posted", "deduped"):
        raise RuntimeError(
            f"post_message rejected; file_id={created['file_id']} "
            f"ready unattached: {json.dumps(posted)[:200]}")
    print(json.dumps({**posted, "file_id": created["file_id"],
                      "filename": created["filename"], "size": size,
                      "sha256": sha}))
    return 0

def get_file(a, direct):
    out = Path(a.out)
    if out.exists() and not a.force:
        raise RuntimeError(f"{out} exists; pass --force to overwrite")
    created = json.loads(_run_call(
        "create_file_download", {"file_id": a.file_id}, direct))
    if created.get("status") != "ready":
        raise RuntimeError("create_file_download: not_found")
    # Explicit metadata contract, zero-byte included: size is a
    # non-negative int (bool excluded) and sha256 is 64 hex chars.
    # Anything else discards before streaming/publishing.
    _size, _sha = created.get("size"), created.get("sha256")
    if (not isinstance(_size, int) or isinstance(_size, bool)
            or _size < 0 or not isinstance(_sha, str)
            or len(_sha) != 64
            or any(c not in "0123456789abcdef" for c in _sha.lower())):
        raise RuntimeError("create_file_download: invalid metadata")
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=out.name + ".",
                               suffix=".part")
    total, h = 0, hashlib.sha256()
    try:
        with os.fdopen(fd, "wb") as fh:
            # Download token is reusable until expiry by design:
            # resume with Range after a truncated stream instead of
            # discarding progress (live proxy truncation smoke).
            for attempt in range(8):
                if total >= created["size"]:
                    break
                extra = ({"Range": f"bytes={total}-"}
                         if total else None)
                try:
                    with _http_stream(
                            "GET", created["download_path"],
                            created["download_token"],
                            extra_headers=extra) as resp:
                        if total and getattr(resp, "status", 206) == 200:
                            # Server ignored Range: restart cleanly.
                            # Local seek/truncate failure is storage
                            # fatal, never resumable network retry.
                            try:
                                fh.seek(0); fh.truncate()
                            except OSError as exc:
                                raise RuntimeError(
                                    "download storage write failed; "
                                    f"discarded: {exc}") from exc
                            total, h = 0, hashlib.sha256()
                        while True:
                            try:
                                chunk = resp.read(256 * 1024)
                            except (OSError,
                                    http.client.HTTPException):
                                # Network truncation: resume from
                                # total, which counts only bytes
                                # fully written locally (below).
                                break
                            if not chunk:
                                break
                            if total + len(chunk) > created["size"]:
                                # Hard cap while streaming: a wrong/
                                # compromised endpoint must not fill
                                # the disk before final size check.
                                raise RuntimeError(
                                    "download exceeds declared size; "
                                    "discarded")
                            # Local storage write FIRST, fully:
                            # count/hash only after every byte is
                            # written. A partial write / ENOSPC
                            # here is fatal, never resumable --
                            # counting first would let Range resume
                            # skip unwritten bytes and publish a
                            # truncated file under a matching
                            # received-bytes hash (Dot PR8 P1).
                            view = memoryview(chunk)
                            while view:
                                try:
                                    written = fh.write(view)
                                except OSError as exc:
                                    raise RuntimeError(
                                        "download storage write "
                                        f"failed; discarded: {exc}"
                                    ) from exc
                                if not written:
                                    raise RuntimeError(
                                        "download storage write "
                                        "failed; discarded: "
                                        "short write")
                                view = view[written:]
                            total += len(chunk)
                            h.update(chunk)
                except (OSError, http.client.HTTPException):
                    # Connect/request-phase network errors only;
                    # storage errors above are RuntimeError.
                    if total >= created["size"]:
                        break
                    if attempt == 7:
                        raise
                if total < created["size"] and attempt < 7:
                    time.sleep(min(0.5 * (attempt + 1), 2.0))
            try:
                fh.flush()
                os.fsync(fh.fileno())
            except OSError as exc:
                raise RuntimeError(
                    f"download storage write failed; discarded: {exc}"
                ) from exc
        if total != created["size"] or h.hexdigest() != created["sha256"]:
            raise RuntimeError("download size/sha256 mismatch; discarded")
        # Re-read the temp file itself before atomic publish: the
        # published bytes, not just received bytes, must match the
        # declared length+SHA (partial-write false-success guard).
        if (os.path.getsize(tmp) != created["size"]
                or _sha256_file(tmp) != created["sha256"]):
            raise RuntimeError(
                "download temp file size/sha256 mismatch; discarded")
        if a.force:
            os.replace(tmp, out)
        else:
            # Atomic no-clobber publication: the exists() check at
            # entry races concurrent get-file to the same absent
            # destination (Dot PR7 P2). Hard-link in the same
            # directory fails with FileExistsError if the target
            # appeared meanwhile; original is retained, temp is
            # cleaned by the except path below.
            try:
                os.link(tmp, out)
            except FileExistsError:
                raise RuntimeError(
                    f"{out} exists; pass --force to overwrite")
            os.unlink(tmp)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    print(json.dumps({"file_id": a.file_id, "out": str(out),
                      "size": total, "sha256": h.hexdigest()}))
    return 0

# ----------------------------------------------------------------------- CLI
def _list_args(a):
    # R13: CLI always sends explicit new-style params (never the
    # old-schema newest20-preview path) and defaults to metadata;
    # bodies only via --include-body or `get <id>`.
    args = {"recipient": a.recipient.strip().lower(),
            "unread_only": not a.all,
            "limit": a.limit if a.limit is not None else 1000,
            "include_body": bool(a.include_body),
            "newest_first": bool(a.newest)}
    if a.offset:
        args["offset"] = a.offset
    if a.sender:
        args["sender"] = a.sender.strip().lower()
    if getattr(a, "archive", False) or a.all:
        args["include_archive"] = True
    return args


def _list_is_default(a):
    return (not a.all and a.limit is None and not a.offset
            and not getattr(a, "archive", False)
            and a.include_body is None and not a.newest and not a.sender)


def _resolve_identity_defaults(a):
    """Fill unset identity args from the configured principal (#25).

    list --recipient and post/send-file --sender default to the bound
    principal identity (MAILBOX_SSE_RECIPIENT / MAILBOX_RECIPIENT,
    else "muse" for back-compat) instead of hardcoding "muse", so a
    non-muse principal polls/posts as itself. An explicit argument
    always wins. Destination defaults (post -> gemini, send-file ->
    dot) are not identity and stay untouched."""
    if a.cmd == "list" and a.recipient is None:
        a.recipient = sse_recipient()
    if a.cmd in ("post", "send-file") and a.sender is None:
        a.sender = sse_recipient()
    return a


def _build_parser():
    p = argparse.ArgumentParser()
    p.add_argument("--direct", action="store_true",
                   help="bypass daemon (old SSH-per-call behaviour)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="{ping,list,get,post,ack,daemon-status,daemon-start,daemon-stop,daemon-restart}")
    sub.add_parser("ping")
    lp = sub.add_parser("list")
    lp.add_argument("--recipient", default=None,
                    help="inbox to list (default: configured "
                         "principal: MAILBOX_SSE_RECIPIENT, else "
                         "MAILBOX_RECIPIENT)")
    lp.add_argument("--all", action="store_true")
    lp.add_argument("--limit", type=int, default=None)
    lp.add_argument("--archive", action="store_true",
                    help="include archived history (with --all)")
    lp.add_argument("--offset", type=int, default=0)
    lp.add_argument("--include-body", dest="include_body",
                    action="store_true", default=None)
    lp.add_argument("--no-body", dest="include_body", action="store_false")
    lp.add_argument("--newest", action="store_true")
    lp.add_argument("--sender", default="")
    pp = sub.add_parser("post")
    pp.add_argument("--sender", default=None,
                    help="posting identity (default: configured "
                         "principal: MAILBOX_SSE_RECIPIENT, else "
                         "MAILBOX_RECIPIENT)")
    pp.add_argument("--recipient", default="gemini")
    pp.add_argument("--subject", required=True)
    pp.add_argument("--body")
    pp.add_argument("--body-file")
    gp = sub.add_parser("get", help="fetch one full message by id "
                        "(no ack side effect)")
    gp.add_argument("message_id")
    ap = sub.add_parser("ack")
    ap.add_argument("message_id")
    sf = sub.add_parser("send-file", help="stream a file to a recipient "
                        "and post a message with it attached")
    sf.add_argument("path")
    sf.add_argument("--sender", default=None,
                    help="posting identity (default: configured "
                         "principal: MAILBOX_SSE_RECIPIENT, else "
                         "MAILBOX_RECIPIENT)")
    sf.add_argument("--recipient", default="dot")
    sf.add_argument("--subject", required=True)
    sf.add_argument("--body")
    sf.add_argument("--body-file")
    sf.add_argument("--filename", default="")
    gf = sub.add_parser("get-file", help="download an attached file "
                        "by file_id (streaming, sha256-verified)")
    gf.add_argument("file_id")
    gf.add_argument("--out", required=True)
    gf.add_argument("--force", action="store_true")
    sub.add_parser("daemon-status")
    sub.add_parser("daemon-start")
    sub.add_parser("daemon-stop")
    sub.add_parser("daemon-restart")
    sub.add_parser("_daemon")
    with contextlib.suppress(Exception):  # hide internal cmd from help
        sub._choices_actions = [c for c in sub._choices_actions
                                if c.dest != "_daemon"]
    return p


def main(argv=None):
    a = _resolve_identity_defaults(_build_parser().parse_args(argv))

    if a.cmd == "_daemon":
        return asyncio.run(serve_daemon())

    direct = a.direct or os.environ.get("MAILBOX_CLI_DIRECT") == "1"
    try:
        if a.cmd.startswith("daemon-"):
            return _daemon_admin(a.cmd)
        if a.cmd == "ping":
            print(_run_call("ping", {}, direct))
        elif a.cmd == "list":
            recipient = a.recipient.strip().lower()
            if _list_is_default(a):
                out, total = _run_list_default(recipient, direct)
                print(out)
                if total:
                    print(f"note: 0 unread, but {total} read message(s) for "
                          f"{recipient!r} exist; use --all to see them",
                          file=sys.stderr)
            else:
                print(_run_call("list_inbox", _list_args(a), direct))
        elif a.cmd == "post":
            body = a.body or open(a.body_file).read()
            print(_run_call("post_message",
                  {"sender": a.sender.strip().lower(),
                   "recipient": a.recipient.strip().lower(),
                   "subject": a.subject, "body": body}, direct))
        elif a.cmd == "get":
            print(_run_call("get_message",
                            {"message_id": a.message_id}, direct))
        elif a.cmd == "ack":
            print(_run_call("ack_message",
                            {"message_id": a.message_id}, direct))
        elif a.cmd == "send-file":
            return send_file(a, direct)
        elif a.cmd == "get-file":
            return get_file(a, direct)
    except DaemonUnknownOutcome as exc:
        print(f"mailbox_cli: {_sanitize(exc)}; OUTCOME UNKNOWN - the "
              f"write may have committed, do not retry blindly; "
              f"verify with list first", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"mailbox_cli: {_sanitize(exc)}", file=sys.stderr)
        return 1
    return 0


def _run_call(tool, args, direct):
    if direct:
        return asyncio.run(call(tool, args))
    try:
        return call_via_daemon(tool, args)
    except DaemonUnavailable as exc:
        # Request never reached a daemon: safe direct fallback.
        print(f"mailbox_cli: daemon unavailable ({_sanitize(exc)}); "
              f"falling back to direct", file=sys.stderr)
        return asyncio.run(call(tool, args))


def _run_list_default(recipient, direct):
    if direct:
        return asyncio.run(list_retry(recipient))
    try:
        return list_via_daemon(recipient)
    except DaemonUnavailable as exc:
        print(f"mailbox_cli: daemon unavailable ({_sanitize(exc)}); "
              f"falling back to direct", file=sys.stderr)
        return asyncio.run(list_retry(recipient))


def _daemon_admin(cmd):
    d = runtime_dir()
    if cmd == "daemon-status":
        try:
            st = _daemon_status(d)
            st["socket"] = str(d / "daemon.sock")
            # Effective mode/principal (never secret) + whether this
            # CLI's env identity matches; old daemons report no
            # identity and therefore never match.
            st["expected_identity"] = daemon_identity()
            st["identity_match"] = (
                {"auth_mode": st.get("auth_mode"),
                 "principal": st.get("principal"),
                 "origin": st.get("origin"),
                 "identity_protocol": st.get("identity_protocol"),
                 "expected_scope": st.get("expected_scope")}
                == st["expected_identity"])
            print(json.dumps(st))
            return 0
        except (DaemonUnavailable, DaemonUnknownOutcome):
            print(json.dumps({"ok": False, "running": False,
                              "socket": str(d / "daemon.sock")}))
            return 1
    if cmd == "daemon-start":
        st = ensure_daemon(d)
        st["socket"] = str(d / "daemon.sock")
        print(json.dumps(st))
        return 0
    if cmd in ("daemon-stop", "daemon-restart"):
        try:
            _send_request({"op": "stop"}, d=d, timeout=10)
            for _ in range(150):
                try:
                    _daemon_status(d, timeout=1)
                    time.sleep(0.1)
                except (DaemonUnavailable, DaemonUnknownOutcome):
                    break
        except (DaemonUnavailable, DaemonUnknownOutcome):
            pass
        if cmd == "daemon-stop":
            print(json.dumps({"ok": True, "stopped": True}))
            return 0
        st = ensure_daemon(d)
        st["socket"] = str(d / "daemon.sock")
        print(json.dumps(st))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
