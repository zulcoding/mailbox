"""Auth-mode usage inventory tests: compat migration telemetry.

Counts per (mode, principal) with no secrets; rejected auth is not
counted; /healthz exposes aggregate mode totals only (no names).
"""
import asyncio, importlib.util, json, os, tempfile
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="mbauth-")
store = Path(tmp) / "mailbox.json"
store.write_text("[]")
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_PATH_SECRET"] = "admin-secret-0123456789abcdef"
os.environ["MAILBOX_ADMIN_ENABLED"] = "1"
os.environ["MAILBOX_SECRET_PATH_COMPAT"] = "1"
os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"] = json.dumps({
    "muse": {"secret": "muse-secret-0123456789abcdef",
             "send_to": ["dot", "gemini"]},
    "dot": {"secret": "dot-secret-0123456789abcdef0",
            "send_to": ["muse"]},
})
spec = importlib.util.spec_from_file_location(
    "mailbox_mcp_auth_usage", Path(__file__).parent / "mailbox_mcp.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

import httpx

ADMIN = "admin-secret-0123456789abcdef"
MUSE = "muse-secret-0123456789abcdef"
DOT = "dot-secret-0123456789abcdef0"


async def _dummy_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b"{}"})


def _rows():
    return {(r["mode"], r["principal"]): r["count"]
            for r in mod._auth_usage_snapshot()}


async def main():
    app = mod._EventsMiddleware(_dummy_app)
    transport = httpx.ASGITransport(app=app)
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://t") as client:
        # bearer principal on plain /mcp
        r = await client.post("/mcp", json=ping, headers={
            "Authorization": f"Bearer {MUSE}"})
        assert r.status_code == 200, r.status_code
        # secret-path principal (compat)
        r = await client.post(f"/{DOT}/mcp", json=ping)
        assert r.status_code == 200, r.status_code
        # legacy admin path
        r = await client.post(f"/{ADMIN}/mcp", json=ping)
        assert r.status_code == 200, r.status_code
        # rejected: unknown bearer + unauthenticated /mcp not counted
        r = await client.post("/mcp", json=ping, headers={
            "Authorization": "Bearer unknown-secret-0123456789"})
        assert r.status_code == 401, r.status_code
        r = await client.post("/mcp", json=ping)
        assert r.status_code == 401, r.status_code
    rows = _rows()
    assert rows[("bearer_principal", "muse")] == 1, rows
    assert rows[("secret_path_principal", "dot")] == 1, rows
    assert rows[("admin_path", "admin")] == 1, rows
    assert sum(rows.values()) == 3, rows
    print("mcp auth modes counted, rejected not counted ok")

    # SSE auth modes (direct authenticate calls)
    status, _ = mod._sse_authenticate(
        None, "dot", {"authorization": f"Bearer {DOT}"})
    assert status == 200
    status, _ = mod._sse_authenticate(DOT, "dot", {})
    assert status == 200
    status, _ = mod._sse_authenticate(ADMIN, "muse", {})
    assert status == 200
    status, _ = mod._sse_authenticate(
        None, "muse", {"authorization": f"Bearer {DOT}"})
    assert status == 403
    rows = _rows()
    assert rows[("sse_bearer_principal", "dot")] == 1, rows
    assert rows[("sse_secret_path_principal", "dot")] == 1, rows
    assert rows[("sse_admin_path", "admin")] == 1, rows
    print("sse auth modes counted ok")

    # snapshot carries no secret material; healthz totals aggregate only
    snap = json.dumps(mod._auth_usage_snapshot())
    for secret in (ADMIN, MUSE, DOT):
        assert secret not in snap
    resp = await mod.healthz(None)
    body = json.loads(resp.body)
    assert body["auth_modes"]["bearer_principal"] == 1, body
    assert body["auth_modes"]["secret_path_principal"] == 1, body
    assert "muse" not in json.dumps(body["auth_modes"]), body
    print("snapshot secret-free, healthz aggregate-only ok")
    print("auth usage tests PASS")


if __name__ == "__main__":
    asyncio.run(main())
