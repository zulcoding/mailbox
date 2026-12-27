"""SSE event stream tests (2026-12-25): auth admin/principal own/other,
ready+heartbeat, post delivers payload-fields-only, cap, slow-consumer
drop, disconnect cleanup, webhook events regression."""
import asyncio, importlib.util, json, logging, os, tempfile
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="mbsse-")
store = Path(tmp) / "mailbox.json"
store.write_text("[]")
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_PATH_SECRET"] = "admin-secret-0123456789abcdef"
os.environ["MAILBOX_ADMIN_ENABLED"] = "1"
os.environ.pop("MAILBOX_TOKEN", None)
os.environ.pop("MAILBOX_TOKEN_REQUIRED", None)
os.environ["MAILBOX_SSE_HEARTBEAT_SECONDS"] = "0.2"
os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"] = json.dumps({
    "muse": {"secret": "muse-secret-0123456789abcdef",
             "send_to": ["dot", "gemini"]},
    "dot": {"secret": "dot-secret-0123456789abcdef0",
            "send_to": ["muse"]},
})
spec = importlib.util.spec_from_file_location(
    "mailbox_mcp_sse", Path(__file__).parent / "mailbox_mcp.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

import httpx

logging.getLogger("httpx").setLevel(logging.WARNING)  # URLs carry fixtures
APP = mod._EventsMiddleware(mod.mcp.streamable_http_app())
ADMIN = "admin-secret-0123456789abcdef"
MUSE = "muse-secret-0123456789abcdef"
DOT = "dot-secret-0123456789abcdef0"


def as_principal(name, send_to):
    mod._current_principal.set(
        {"name": name, "send_to": set(send_to), "act_as": set()})


async def read_until(lines, needle, timeout=5):
    got = []
    async def _read():
        async for line in lines:
            got.append(line)
            if needle in line:
                return
    await asyncio.wait_for(_read(), timeout)
    return got


async def main():
    # Real uvicorn: httpx ASGITransport buffers streaming responses.
    import threading, uvicorn
    config = uvicorn.Config(APP, host="127.0.0.1", port=18765,
                            log_level="error", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started
    try:
        await run_checks()
    finally:
        server.should_exit = True
        thread.join(timeout=10)


async def run_checks():
    async with httpx.AsyncClient(base_url="http://127.0.0.1:18765",
                                 trust_env=False) as client:
        # unknown secret: uniform 404, no oracle
        r = await client.get("/nope-nope-nope/events/stream",
                             params={"recipient": "muse"})
        assert r.status_code == 404, r.status_code
        # principal path, compat off: uniform 404 (even other recipient)
        r = await client.get(f"/{DOT}/events/stream",
                             params={"recipient": "muse"})
        assert r.status_code == 404, r.status_code
        # invalid recipient (admin): 400
        r = await client.get(f"/{ADMIN}/events/stream",
                             params={"recipient": "../etc"})
        assert r.status_code == 400, r.status_code
        print("auth unknown404/principal-other403/invalid400 ok")
        # Dot R1 P2: compat OFF (default) principal secret-path = 404
        # uniform; bearer own works, bearer other 403, unknown/no 401
        assert mod.SECRET_PATH_COMPAT is False
        r = await client.get(f"/{DOT}/events/stream",
                             params={"recipient": "dot"})
        assert r.status_code == 404, r.status_code
        r = await client.get("/events/stream",
                             params={"recipient": "muse"},
                             headers={"Authorization": f"Bearer {DOT}"})
        assert r.status_code == 403, r.status_code
        r = await client.get("/events/stream",
                             params={"recipient": "dot"},
                             headers={"Authorization": "Bearer nope"})
        assert r.status_code == 401, r.status_code
        r = await client.get("/events/stream",
                             params={"recipient": "dot"})
        assert r.status_code == 401, r.status_code
        async with client.stream(
                "GET", "/events/stream", params={"recipient": "dot"},
                headers={"Authorization": f"Bearer {DOT}"}) as resp:
            assert resp.status_code == 200, resp.status_code
            lines = resp.aiter_lines()
            await read_until(lines, '"recipient": "dot"')
        print("compat-off path404 + bearer own/other/unknown ok")
        # admin retired: admin path 403 (mirror MCP_PATH)
        mod.ADMIN_ENABLED = False
        try:
            r = await client.get(f"/{ADMIN}/events/stream",
                                 params={"recipient": "muse"})
            assert r.status_code == 403, r.status_code
        finally:
            mod.ADMIN_ENABLED = True
        print("admin retired 403 ok")
        # MAILBOX_TOKEN gate on admin path: wrong presented 401,
        # required-missing 401, correct X-API-Key 200, principal
        # bearer exempt even with TOKEN set.
        mod.TOKEN = "token-0123456789abcdef0123"
        mod.TOKEN_REQUIRED = True
        try:
            r = await client.get(
                f"/{ADMIN}/events/stream", params={"recipient": "muse"},
                headers={"X-API-Key": "wrong-token-0123456789"})
            assert r.status_code == 401, r.status_code
            r = await client.get(f"/{ADMIN}/events/stream",
                                 params={"recipient": "muse"})
            assert r.status_code == 401, r.status_code
            async with client.stream(
                    "GET", f"/{ADMIN}/events/stream",
                    params={"recipient": "muse"},
                    headers={"X-API-Key": mod.TOKEN}) as resp:
                assert resp.status_code == 200, resp.status_code
                await read_until(resp.aiter_lines(),
                                 '"recipient": "muse"')
            async with client.stream(
                    "GET", "/events/stream", params={"recipient": "dot"},
                    headers={"Authorization": "Bearer " + DOT}) as resp:
                assert resp.status_code == 200, resp.status_code
                await read_until(resp.aiter_lines(),
                                 '"recipient": "dot"')
        finally:
            mod.TOKEN_REQUIRED = False
            mod.TOKEN = ""
        print("MAILBOX_TOKEN gate + principal exempt ok")
        # Neon P2 regression: abort before generator starts (send
        # fails on response.start) must not leak subscriber slots.
        async def aborting_send(_msg):
            raise RuntimeError("client aborted pre-generator")

        async def _receive():
            return {"type": "http.disconnect"}

        for _ in range(8):
            scope = {"type": "http", "method": "GET",
                     "path": "/events/stream",
                     "query_string": b"recipient=dot"}
            try:
                await mod._handle_sse(
                    scope, _receive, aborting_send,
                    {"authorization": "Bearer " + DOT})
                raise AssertionError("abort must propagate")
            except RuntimeError:
                pass
        # Previous real-uvicorn streams unregister asynchronously on
        # disconnect (heartbeat write); poll bounded so a genuine
        # pre-generator abort leak still fails, cleanup race does not.
        for _ in range(100):
            if not mod._sse_subscribers.get("dot"):
                break
            await asyncio.sleep(0.05)
        assert not mod._sse_subscribers.get("dot"), mod._sse_subscribers
        probe = mod._SseSubscriber("dot", asyncio.get_running_loop())
        assert mod._sse_register(probe), "cap leaked by pre-gen aborts"
        mod._sse_unregister(probe)
        print("pre-generator abort slot-leak regression ok")
        mod.SECRET_PATH_COMPAT = True  # legacy opt-in for path tests
        r = await client.get(f"/{DOT}/events/stream",
                             params={"recipient": "muse"})
        assert r.status_code == 403, r.status_code  # compat: scope 403

        # principal own stream: ready, heartbeat, post event payload only
        async with client.stream(
                "GET", f"/{DOT}/events/stream",
                params={"recipient": "dot"}) as resp:
            assert resp.status_code == 200, resp.status_code
            assert resp.headers["content-type"].startswith(
                "text/event-stream")
            lines = resp.aiter_lines()
            got = await read_until(lines, '"recipient": "dot"')
            assert any("event: ready" in g for g in got), got
            got = await read_until(lines, ": heartbeat")
            assert got[-1].startswith(": heartbeat"), got
            as_principal("muse", ["dot"])
            posted = json.loads(mod.post_message(
                "muse", "dot", "subj-secret", "body-secret"))
            got = await read_until(lines, posted["id"])
            data = [g[5:].strip() for g in got if g.startswith("data:")]
            payload = json.loads(data[-1])
            assert set(payload) == {"message_id", "recipient", "sender",
                                    "created_at"}, payload
            assert payload["message_id"] == posted["id"]
            assert payload["recipient"] == "dot"
            assert payload["sender"] == "muse"
            assert "subj-secret" not in json.dumps(payload)
            assert "body-secret" not in json.dumps(payload)
        print("principal own ready+heartbeat+event-fields-only ok")
        # disconnect cleanup
        for _ in range(50):
            if not mod._sse_subscribers.get("dot"):
                break
            await asyncio.sleep(0.1)
        assert not mod._sse_subscribers.get("dot"), mod._sse_subscribers
        print("disconnect cleanup ok")

        # admin stream any recipient
        async with client.stream(
                "GET", f"/{ADMIN}/events/stream",
                params={"recipient": "muse"}) as resp:
            assert resp.status_code == 200
            lines = resp.aiter_lines()
            await read_until(lines, '"recipient": "muse"')
            as_principal("dot", ["muse"])
            posted = json.loads(mod.post_message(
                "dot", "muse", "hi", "there"))
            got = await read_until(lines, posted["id"])
            assert any("event: message" in g for g in got), got
        print("admin any-recipient ok")
        mod.SECRET_PATH_COMPAT = False

        # cap: 8 registered -> 9th HTTP subscribe is 429
        loop = asyncio.get_running_loop()
        fakes = [mod._SseSubscriber("captest", loop) for _ in range(8)]
        for f in fakes:
            assert mod._sse_register(f)
        assert not mod._sse_register(mod._SseSubscriber("captest", loop))
        r = await client.get(f"/{ADMIN}/events/stream",
                             params={"recipient": "captest"})
        assert r.status_code == 429, r.status_code
        for f in fakes:
            mod._sse_unregister(f)
        print("subscriber cap 8 + 429 ok")

    # slow consumer: full bounded queue -> dropped, publish never blocks
    loop = asyncio.get_running_loop()
    slow = mod._SseSubscriber("slowtest", loop)
    assert mod._sse_register(slow)
    for i in range(mod.SSE_QUEUE_MAX):
        slow.queue.put_nowait({"message_id": f"m{i}"})
    mod._publish_sse({"id": "overflow1", "recipient": "slowtest",
                      "sender": "muse", "created_at": "t"})
    await asyncio.sleep(0.2)  # let call_soon_threadsafe run
    assert slow.closed, "slow consumer not dropped"
    assert not mod._sse_subscribers.get("slowtest")
    assert slow.queue.get_nowait() is None  # generator wake sentinel
    print("slow-consumer drop ok")

    # isolation A/B + catchup race + publish under full queue:
    # dot subscriber must not receive muse event; a message posted
    # while unsubscribed is recovered via list_inbox (polling truth);
    # post_message succeeds even with a full slow-consumer queue.
    async with httpx.AsyncClient(base_url="http://127.0.0.1:18765",
                                 trust_env=False) as client:
        async with client.stream(
                "GET", "/events/stream", params={"recipient": "dot"},
                headers={"Authorization": f"Bearer {DOT}"}) as resp:
            assert resp.status_code == 200
            lines = resp.aiter_lines()
            await read_until(lines, '"recipient": "dot"')
            slow = mod._SseSubscriber("dot", asyncio.get_running_loop())
            assert mod._sse_register(slow)
            for i in range(mod.SSE_QUEUE_MAX):
                slow.queue.put_nowait({"message_id": f"fill{i}"})
            as_principal("dot", ["muse"])
            posted_muse = json.loads(mod.post_message(
                "dot", "muse", "for-muse-only", "x"))
            as_principal("muse", ["dot"])
            posted_dot = json.loads(mod.post_message(
                "muse", "dot", "for-dot", "y"))
            got = await read_until(lines, posted_dot["id"])
            assert posted_muse["id"] not in "\n".join(got), got
            await asyncio.sleep(0.2)
            assert slow.closed  # dropped, post never blocked
        # catchup: posted while no muse subscriber; list recovers it
        as_principal("muse", ["dot"])
        rows = json.loads(mod.list_inbox(
            "muse", unread_only=True, limit=50, include_body=False,
            newest_first=True))
        assert posted_muse["id"] in [r["id"] for r in rows]
    print("isolation A/B + catchup list + full-queue post ok")

    # webhook events regression: list + notify with no subs is a no-op
    result = await mod._handle_events_method("events/list", {})
    assert result["events"][0]["name"] == mod.EVENT_NAME
    mod._notify_event_subscribers(
        {"id": "x1", "recipient": "dot", "created_at": "t"})
    print("webhook events regression ok")


asyncio.run(main())
print("SSE ALL PASS")
