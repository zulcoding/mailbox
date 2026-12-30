"""Auth-mode usage inventory tests: compat migration telemetry.

Counts per (mode, principal, outcome) with no secrets; rejected auth
is not counted; authenticated != authorized_rpc != stream_connect;
/healthz exposes aggregate totals only (no names); the per-principal
inventory tool is admin-only (scoped principals denied).
"""
import asyncio, importlib.util, json, logging, os, tempfile
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="mbauth-")
store = Path(tmp) / "mailbox.json"
store.write_text("[]")
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_PATH_SECRET"] = "admin-secret-0123456789abcdef"
os.environ["MAILBOX_ADMIN_ENABLED"] = "1"
os.environ.pop("MAILBOX_TOKEN", None)
os.environ.pop("MAILBOX_TOKEN_REQUIRED", None)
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

logging.getLogger("httpx").setLevel(logging.WARNING)  # URLs carry fixtures
ADMIN = "admin-secret-0123456789abcdef"
MUSE = "muse-secret-0123456789abcdef"
DOT = "dot-secret-0123456789abcdef0"


async def _dummy_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b"{}"})


def _rows():
    return {(r["mode"], r["principal"], r["outcome"]): r["count"]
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
        # forbidden RPC for a scoped principal: authenticated counts,
        # authorized_rpc does not
        r = await client.post("/mcp", headers={
            "Authorization": f"Bearer {MUSE}"}, json={
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "auth_usage_inventory", "arguments": {}}})
        assert r.status_code == 403, r.status_code
    rows = _rows()
    assert rows[("bearer_principal", "muse", "authenticated")] == 2, rows
    assert rows[("bearer_principal", "muse", "authorized_rpc")] == 1, rows
    assert rows[("secret_path_principal", "dot", "authenticated")] == 1, rows
    assert rows[("secret_path_principal", "dot", "authorized_rpc")] == 1, rows
    assert rows[("admin_path", "admin", "authenticated")] == 1, rows
    assert rows[("admin_path", "admin", "authorized_rpc")] == 1, rows
    print("mcp auth modes counted, rejected/forbidden split ok")

    # bearer-admin route + MAILBOX_TOKEN_REQUIRED rejection
    mod.TOKEN = "token-0123456789abcdef0123"
    mod.TOKEN_REQUIRED = True
    try:
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://t") as client:
            r = await client.post("/mcp", json=ping, headers={
                "Authorization": f"Bearer {mod.TOKEN}"})
            assert r.status_code == 200, r.status_code
            # admin path, token required but missing -> 401, not counted
            r = await client.post(f"/{ADMIN}/mcp", json=ping)
            assert r.status_code == 401, r.status_code
            # admin path, wrong token -> 401, not counted
            r = await client.post(f"/{ADMIN}/mcp", json=ping, headers={
                "X-API-Key": "wrong-token-0123456789abcde"})
            assert r.status_code == 401, r.status_code
            # admin path, correct token -> counted
            r = await client.post(f"/{ADMIN}/mcp", json=ping, headers={
                "X-API-Key": mod.TOKEN})
            assert r.status_code == 200, r.status_code
    finally:
        mod.TOKEN_REQUIRED = False
        mod.TOKEN = ""
    rows = _rows()
    assert rows[("bearer_admin", "admin", "authenticated")] == 1, rows
    assert rows[("bearer_admin", "admin", "authorized_rpc")] == 1, rows
    assert rows[("admin_path", "admin", "authenticated")] == 2, rows
    print("bearer-admin + token-required rejection ok")

    # SSE authenticate alone must NOT count (no stream yet)
    status, _, mode = mod._sse_authenticate(
        None, "dot", {"authorization": f"Bearer {DOT}"})
    assert (status, mode) == (200, "sse_bearer_principal")
    status, _, mode = mod._sse_authenticate(DOT, "dot", {})
    assert (status, mode) == (200, "sse_secret_path_principal")
    status, _, mode = mod._sse_authenticate(ADMIN, "muse", {})
    assert (status, mode) == (200, "sse_admin_path")
    status, _, mode = mod._sse_authenticate(
        None, "muse", {"authorization": f"Bearer {DOT}"})
    assert status == 403 and mode is None
    assert not any(m.startswith("sse_") for m, _, _ in _rows()), _rows()
    # stream_connect counted only when a subscriber registers:
    # wrong method / invalid recipient after auth count nothing
    os.environ["MAILBOX_SSE_HEARTBEAT_SECONDS"] = "0.05"
    app = mod._EventsMiddleware(_dummy_app)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://t") as client:
        r = await client.post("/events/stream?recipient=dot", headers={
            "Authorization": f"Bearer {DOT}"})
        assert r.status_code == 405, r.status_code
        r = await client.get(
            f"/{ADMIN}/events/stream?recipient=Bad%20Name!")
        assert r.status_code == 400, r.status_code
        assert not any(m.startswith("sse_") for m, _, _ in _rows())
    # direct handler with a send that drops after the ready chunk:
    # deterministic disconnect (httpx ASGI stream close can hang)
    sent = []
    async def _drop_send(message):
        sent.append(message)
        if message["type"] == "http.response.body":
            raise RuntimeError("client disconnect")
    async def _no_receive():
        return {"type": "http.disconnect"}
    try:
        await mod._handle_sse(
            {"type": "http", "method": "GET", "path": "/events/stream",
             "query_string": b"recipient=dot", "headers": []},
            _no_receive, _drop_send,
            {"authorization": f"Bearer {DOT}"})
    except RuntimeError:
        pass
    assert sent and sent[0]["status"] == 200, sent
    rows = _rows()
    assert rows[("sse_bearer_principal", "dot", "stream_connect")] == 1, rows
    print("sse stream_connect only on register ok")

    # snapshot carries no secret material; healthz totals aggregate only
    snap = json.dumps(mod._auth_usage_snapshot())
    for secret in (ADMIN, MUSE, DOT):
        assert secret not in snap
    resp = await mod.healthz(None)
    body = json.loads(resp.body)
    # primary totals: authenticated only, authorized_rpc not double
    assert body["auth_modes"]["bearer_principal"] == 2, body
    assert body["auth_modes"]["secret_path_principal"] == 1, body
    assert body["auth_modes"]["sse_bearer_principal"] == 1, body
    assert body["auth_outcomes"][
        "bearer_principal:authorized_rpc"] == 1, body
    assert "muse" not in json.dumps(body["auth_modes"]), body
    assert "muse" not in json.dumps(body["auth_outcomes"]), body
    # inventory tool: admin snapshot rows; scoped principal denied
    inv = json.loads(mod.auth_usage_inventory())
    assert any(r["mode"] == "bearer_admin" for r in inv["rows"]), inv
    muse = mod.PRINCIPALS_BY_NAME["muse"]
    assert not mod._principal_allows(muse, {
        "method": "tools/call",
        "params": {"name": "auth_usage_inventory", "arguments": {}}})
    print("snapshot secret-free, healthz aggregate-only, tool admin ok")

    # whoami (issue #12): server-derived authenticated identity +
    # own scope only; scoped principals may call it, admin explicit.
    assert mod._principal_allows(muse, {
        "method": "tools/call",
        "params": {"name": "whoami", "arguments": {}}})
    tok = mod._current_principal.set(muse)
    try:
        who = json.loads(mod.whoami())
    finally:
        mod._current_principal.reset(tok)
    assert who == {"principal": "muse", "auth_mode": "principal",
                   "send_to": ["dot", "gemini"], "act_as": []}, who
    assert MUSE not in json.dumps(who) and DOT not in json.dumps(who)
    who_admin = json.loads(mod.whoami())
    assert who_admin == {"principal": None, "auth_mode": "admin",
                         "send_to": None, "act_as": None}, who_admin
    print("whoami identity assertion ok")

    # window provenance: totals are meaningless without their window
    assert inv["window"]["started_at"] <= inv["window"]["now"], inv
    assert inv["window"]["window_seconds"] >= 0, inv
    assert isinstance(body["auth_window_seconds"], int), body
    assert body["auth_window_seconds"] >= 0, body
    print("window provenance ok")

    # rejected_disabled: known credential on a retired transport is
    # counted (straggler visibility after compat0/admin0), response
    # unchanged, unknown credentials never counted, primary totals
    # not inflated.
    health_before = json.loads((await mod.healthz(None)).body)
    mod.SECRET_PATH_COMPAT = False
    mod.ADMIN_ENABLED = False
    mod.TOKEN = "token-0123456789abcdef0123"
    try:
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://t") as client:
            r_known = await client.post(f"/{DOT}/mcp", json=ping)
            r_unknown = await client.post(
                "/unknown-secret-0123456789/mcp", json=ping)
            assert r_known.status_code == r_unknown.status_code, (
                r_known.status_code, r_unknown.status_code)
            r = await client.post(f"/{ADMIN}/mcp", json=ping)
            assert r.status_code == 403, r.status_code
            # Astra P2: legacy admin path + stale/unknown bearer must
            # still count the known admin-path straggler (401 response
            # unchanged); it used to return before admin accounting.
            r = await client.post(f"/{ADMIN}/mcp", json=ping, headers={
                "Authorization": "Bearer <redacted>"})
            assert r.status_code == 401, r.status_code
            # unknown path + stale bearer: nothing known, never counted
            r = await client.post(
                "/unknown-secret-0123456789/mcp", json=ping, headers={
                    "Authorization": "Bearer <redacted>"})
            assert r.status_code == 401, r.status_code
            r = await client.post("/mcp", json=ping, headers={
                "Authorization": f"Bearer {mod.TOKEN}"})
            assert r.status_code == 401, r.status_code
        assert mod._sse_authenticate(DOT, "dot", {})[0] == 404
        # Astra P2: SSE admin known-disabled is 403 (mirrors MCP legacy
        # admin), NOT byte-identical to unknown-secret 404; only the
        # principal secret-path (404) and bearer-admin (401) are uniform.
        assert mod._sse_authenticate(ADMIN, "muse", {})[0] == 403
        assert mod._sse_authenticate(
            None, "muse",
            {"authorization": f"Bearer {mod.TOKEN}"})[0] == 401
        assert mod._sse_authenticate(
            "unknown-secret-0123456789", "muse", {})[0] == 404
    finally:
        mod.SECRET_PATH_COMPAT = True
        mod.ADMIN_ENABLED = True
        mod.TOKEN = ""
    rows = _rows()
    assert rows[("secret_path_principal", "dot",
                 "rejected_disabled")] == 1, rows
    # no-bearer 403 + stale-bearer 401 on the known admin path = 2;
    # the unknown-path stale bearer above added nothing.
    assert rows[("admin_path", "admin", "rejected_disabled")] == 2, rows
    assert rows[("bearer_admin", "admin", "rejected_disabled")] == 1, rows
    assert rows[("sse_secret_path_principal", "dot",
                 "rejected_disabled")] == 1, rows
    assert rows[("sse_admin_path", "admin", "rejected_disabled")] == 1, rows
    assert rows[("sse_bearer_admin", "admin",
                 "rejected_disabled")] == 1, rows
    assert not any("unknown" in name for _, name, _ in rows), rows
    # rejected attempts never inflate primary mode totals
    assert mod._auth_mode_totals()["secret_path_principal"] == 1, rows
    # admin-only surface carries all six rejected_disabled paths...
    inv = json.loads(mod.auth_usage_inventory())
    for mode in ("secret_path_principal", "admin_path", "bearer_admin",
                 "sse_secret_path_principal", "sse_admin_path",
                 "sse_bearer_admin"):
        expected = 2 if mode == "admin_path" else 1
        assert inv["auth_outcomes"][
            f"{mode}:rejected_disabled"] == expected, inv
    assert mod._auth_outcome_totals(
        include_rejected_disabled=True)[
            "secret_path_principal:rejected_disabled"] == 1, rows
    # admin totals reconcile: auth_modes (incl. rejected_disabled)
    # equals auth_outcomes minus the authorized_rpc subset, per mode.
    for mode in ("secret_path_principal", "admin_path", "bearer_admin",
                 "sse_secret_path_principal", "sse_admin_path",
                 "sse_bearer_admin"):
        outcome_sum = sum(
            count for key, count in inv["auth_outcomes"].items()
            if key.startswith(f"{mode}:")
            and not key.endswith(":authorized_rpc"))
        assert inv["auth_modes"].get(mode, 0) == outcome_sum, (
            mode, inv["auth_modes"], inv["auth_outcomes"])
    # default (healthz) mode totals stay rejected-free
    assert mod._auth_mode_totals()["admin_path"] == 2, rows
    assert mod._auth_mode_totals(
        include_rejected_disabled=True)["admin_path"] == 4, rows
    # ...but unauthenticated /healthz must not: a rejected counter there
    # oracles known vs unknown credentials on retired transports. After
    # all six known-credential probes (+ unknowns), healthz auth totals
    # are byte-identical to before and carry no rejected key at all.
    health_after = json.loads((await mod.healthz(None)).body)
    assert not any(k.endswith(":rejected_disabled")
                   for k in health_after["auth_outcomes"]), health_after
    assert health_after["auth_outcomes"] == \
        health_before["auth_outcomes"], (health_before, health_after)
    assert health_after["auth_modes"] == health_before["auth_modes"], (
        health_before, health_after)
    print("rejected_disabled stragglers counted, unknown ignored ok")
    print("healthz rejected_disabled oracle closed, admin-only ok")

    # With no secret, MCP_PATH aliases /mcp, not a known admin path.
    os.environ.pop("MAILBOX_PATH_SECRET")
    os.environ["MAILBOX_ADMIN_ENABLED"] = "0"
    try:
        no_secret_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(no_secret_mod)
    finally:
        os.environ["MAILBOX_PATH_SECRET"] = ADMIN
        os.environ["MAILBOX_ADMIN_ENABLED"] = "1"
    app = no_secret_mod._EventsMiddleware(_dummy_app)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url="http://t") as client:
        r = await client.post("/mcp", json=ping, headers={
            "Authorization": "Bearer unknown-secret-0123456789"})
        assert (r.status_code, r.content) == (401, b'{"error":"unauthorized"}')
        r = await client.post("/mcp", json=ping)
        assert (r.status_code, r.content) == (403, b'{"error":"forbidden"}')
    rows = no_secret_mod._auth_usage_snapshot()
    assert rows == [], rows
    print("unset admin secret: plain /mcp rejections not counted")
    print("auth usage tests PASS")


if __name__ == "__main__":
    asyncio.run(main())
