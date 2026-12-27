"""Startup auth-matrix tests (Astra #11): admin must fail closed.

Synthetic credentials only. Unit-checks _validate_auth_config across
the admin/roster/secret/token matrix, then proves the public-/mcp
hole config actually refuses to import (SystemExit) while valid
configs import cleanly, in subprocesses with temp stores.
"""
import importlib.util, json, os, subprocess, sys, tempfile
from pathlib import Path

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
    assert e is not None, kw
    assert "weakvalue123" not in e and "xxx" not in e, e

# Subprocess proof: hole config refuses startup, valid config imports.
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

def run_child(extra):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("MAILBOX_")}
    env.update(extra)
    return subprocess.run([sys.executable, "-c", CHILD], env=env,
                          capture_output=True, text=True, timeout=60)

hole = run_child({"MAILBOX_ADMIN_ENABLED": "1"})
assert hole.returncode != 0, hole.stdout + hole.stderr
assert "invalid auth configuration" in hole.stderr, hole.stderr

optional = run_child({"MAILBOX_ADMIN_ENABLED": "1",
                      "MAILBOX_TOKEN": T})
assert optional.returncode != 0, optional.stdout + optional.stderr

valid = run_child({"MAILBOX_ADMIN_ENABLED": "1",
                   "MAILBOX_PATH_SECRET": S})
assert valid.returncode == 0, valid.stdout + valid.stderr
assert S not in valid.stdout + valid.stderr

bearer_only = run_child({"MAILBOX_ADMIN_ENABLED": "1",
                         "MAILBOX_TOKEN": T,
                         "MAILBOX_TOKEN_REQUIRED": "1"})
assert bearer_only.returncode == 0, bearer_only.stdout + bearer_only.stderr
assert T not in bearer_only.stdout + bearer_only.stderr

print("startup auth matrix ok")
