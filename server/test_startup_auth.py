"""Startup auth-matrix tests (Astra #11): admin must fail closed.

Synthetic credentials only. Unit-checks _validate_auth_config across
the admin/roster/secret/token matrix, then checks startup rejection
and runtime MCP/SSE auth in subprocesses with temp stores.
"""
import ast, importlib.util, json, os, subprocess, sys, tempfile
from pathlib import Path

# Scan only f-string expressions; ordinary slices elsewhere are fine.
server_path = Path(__file__).with_name("mailbox_mcp.py")
for field in ast.walk(ast.parse(server_path.read_text(encoding="utf-8"))):
    if isinstance(field, ast.FormattedValue):
        assert not any(isinstance(node, ast.Slice)
                       and isinstance(node.lower, ast.UnaryOp)
                       and isinstance(node.lower.op, ast.USub)
                       for node in ast.walk(field.value)), (
            f"mailbox_mcp.py:{field.value.lineno}: negative slice in f-string")

tmp = tempfile.mkdtemp(prefix="mbstartup-")
store = Path(tmp) / "mailbox.json"
store.write_text("[]")
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_PATH_SECRET"] = "admin-secret-0123456789abcdef"
os.environ["MAILBOX_ADMIN_ENABLED"] = "1"
os.environ.pop("MAILBOX_TOKEN", None)
os.environ.pop("MAILBOX_TOKEN_REQUIRED", None)
os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"] = json.dumps({
    "muse": {"secret": "muse-secret-0123456789abcdef",
             "send_to": ["dot"]},
})
spec = importlib.util.spec_from_file_location(
    "mailbox_mcp_startup_auth", Path(__file__).parent / "mailbox_mcp.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

S = "s" * 24
T = "t" * 24
TEMPLATE = "{" + "p" * 22 + "}"
V = mod._validate_auth_config

def err(**kw):
    base = dict(admin_enabled=True, secret="", token="",
                token_required=False, has_principals=False)
    base.update(kw)
    return V(**base)

# The hole: admin on, no roster, no secret, token absent or optional.
assert err() is not None
assert err(token=T) is not None
# Mandatory bearer token alone is an effective admin gate.
assert err(token=T, token_required=True) is None
# Secret path alone is an effective admin gate.
assert err(secret=S) is None
assert err(secret=S, has_principals=True) is None
# Roster + bearer token: admin reachable only with the token.
assert err(token=T, has_principals=True) is None
# Admin on but no admin credential at all, roster or not.
assert err(has_principals=True) is not None
# Token-required without a token is inconsistent in every mode.
assert err(secret=S, token_required=True) is not None
assert err(admin_enabled=False, token_required=True,
           has_principals=True) is not None
# Principal-only mode needs no admin credential.
assert err(admin_enabled=False, has_principals=True) is None
# Weak admin credentials are rejected; values never echoed.
for kw in (dict(secret="weakvalue123"), dict(secret="x" * 23 + "/"),
           dict(secret="x" * 23 + " "), dict(secret=S, token="weakvalue123"),
           dict(token="weakvalue123", token_required=True)):
    e = err(**kw)
    assert e is not None
    assert "weakvalue123" not in e and "xxx" not in e
for admin in (True, False):
    for secret in (TEMPLATE, "{" + S, S + "}"):
        e = err(admin_enabled=admin, secret=secret, has_principals=True)
        assert e and "MAILBOX_PATH_SECRET" in e and secret not in e
# Use embedded characters so length and edge-whitespace checks cannot mask them.
invalid_tokens = (" " * 24, " " + T, T + "\t") + tuple(
    T + c + "x" for c in ("\u00e9", "\r", "\n", "\x01", "\x7f"))
# NUL is not representable in an environment variable; validator-only.
for token in (*invalid_tokens, T + "\0x"):
    e = err(token=token, token_required=True)
    assert e and "MAILBOX_TOKEN" in e and token not in e and T not in e
invalid_path_chars = (S + "\u00e9", S + "\x01", S + "\x7f")
for admin in (True, False):
    for secret in invalid_path_chars:
        e = err(admin_enabled=admin, secret=secret, has_principals=True)
        assert e and "MAILBOX_PATH_SECRET" in e and secret not in e and S not in e

# Each check imports with its own startup environment and temp store.
SERVER = str(Path(__file__).parent / "mailbox_mcp.py")
CHILD = (
    "import importlib.util, os, tempfile\n"
    "from pathlib import Path\n"
    "tmp = tempfile.mkdtemp()\n"
    "store = Path(tmp) / 'mailbox.json'; store.write_text('[]')\n"
    "os.environ['MAILBOX_STORE'] = str(store)\n"
    f"spec = importlib.util.spec_from_file_location('m', {SERVER!r})\n"
    "mod = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(mod)\n"
    "print('imported', mod.MCP_PATH == '/mcp')\n")

RUNTIME = """
import asyncio
import logging
import httpx

# FastMCP configures logging; httpx INFO includes the request URL.
logging.getLogger("httpx").setLevel(logging.WARNING)

async def sse_status(app, path, headers):
    # Disconnect once the HTTP status has been sent; no infinite stream
    # buffering and no need to patch the handler or its auth guards.
    started = asyncio.Event()
    status = None

    async def receive():
        await started.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            started.set()

    await asyncio.wait_for(app({
        "type": "http", "method": "GET", "asgi": {"spec_version": "2.3"},
        "path": path,
        "query_string": b"recipient=muse",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }, receive, send), timeout=5)
    return status

async def check_routes():
    inner = mod.mcp.streamable_http_app()
    app = mod._EventsMiddleware(inner)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "startup-auth-test", "version": "0"}}}
    accept = {"Accept": "application/json, text/event-stream"}
    async with inner.router.lifespan_context(inner):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://test") as client:
            for token, expected in ((None, 401), ("invalid", 401), (mod.TOKEN, 200)):
                auth = {} if token is None else {"Authorization": f"Bearer {token}"}
                r = await client.post(mod.MCP_PATH, json=init, headers=accept | auth)
                assert r.status_code == expected, ("MCP", expected, r.status_code)
                if expected == 200:
                    assert '"serverInfo"' in r.text
                status = await sse_status(app, "/events/stream", auth)
                assert status == expected, ("bearer SSE", expected, status)
                if mod.SECRET:
                    status = await sse_status(
                        app, f"/{mod.SECRET}/events/stream", auth)
                    assert status == expected, ("path SSE", expected, status)
            if mod.SECRET:
                # Satisfy the token gate so this actually tests routing.
                headers = accept | {"Authorization": f"Bearer {mod.TOKEN}"}
                r = await client.post("/unrelated/mcp", json=init, headers=headers)
                assert r.status_code == 404, r.status_code

asyncio.run(check_routes())
"""

def run_child(extra, runtime=False):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("MAILBOX_")}
    env.update(extra)
    script = CHILD + (RUNTIME if runtime else "")
    return subprocess.run([sys.executable, "-c", script], env=env,
                          capture_output=True, text=True, timeout=60)

hole = run_child({"MAILBOX_ADMIN_ENABLED": "1"})
assert hole.returncode != 0, "startup accepted admin without credentials"
assert "invalid auth configuration" in hole.stderr

optional = run_child({"MAILBOX_ADMIN_ENABLED": "1",
                      "MAILBOX_TOKEN": T})
assert optional.returncode != 0, "startup accepted optional bearer alone"

valid = run_child({"MAILBOX_ADMIN_ENABLED": "1",
                   "MAILBOX_PATH_SECRET": S})
assert valid.returncode == 0, "startup rejected valid literal path secret"
assert S not in valid.stdout + valid.stderr

def assert_rejected(extra, env_name, *credentials):
    result = run_child(extra)
    assert result.returncode != 0, f"startup accepted invalid {env_name}"
    assert "invalid auth configuration" in result.stderr
    assert env_name in result.stderr
    assert all(c not in result.stdout + result.stderr for c in credentials)

for admin in ("0", "1"):
    for secret in (TEMPLATE, *invalid_path_chars):
        assert_rejected({"MAILBOX_ADMIN_ENABLED": admin,
                         "MAILBOX_PATH_SECRET": secret,
                         "MAILBOX_PRINCIPAL_SECRETS_JSON":
                             os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"]},
                        "MAILBOX_PATH_SECRET", secret, S)
for token in invalid_tokens:
    assert_rejected({"MAILBOX_ADMIN_ENABLED": "1", "MAILBOX_TOKEN": token,
                     "MAILBOX_TOKEN_REQUIRED": "1"}, "MAILBOX_TOKEN", token, T)

for required in ("1", " 1 "):
    for secret in ("", S):
        result = run_child({"MAILBOX_ADMIN_ENABLED": "1", "MAILBOX_TOKEN": T,
                            "MAILBOX_PATH_SECRET": secret,
                            "MAILBOX_TOKEN_REQUIRED": required}, runtime=True)
        assert result.returncode == 0, (
            f"runtime checks failed (token flag={required!r}, path={bool(secret)})")
        assert T not in result.stdout + result.stderr
        assert not secret or secret not in result.stdout + result.stderr

print("startup auth matrix and MCP/SSE runtime guards ok")
