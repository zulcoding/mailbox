#!/usr/bin/env python3
"""Unit tests for mailbox_cli daemon mode. Fake MCP + fake secret only."""
import asyncio, contextlib, json, os, socket, stat, subprocess, sys
import tempfile, threading, types, unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mailbox_cli as mc


def _res(text):
    return types.SimpleNamespace(
        content=[types.SimpleNamespace(text=text)])


class FakeSession:
    def __init__(self, factory):
        self.factory = factory

    async def initialize(self):
        if self.factory.fail_init:
            self.factory.fail_init -= 1
            raise RuntimeError("init boom https://mailbox.halotec.my.id/"
                               "FAKESECRET/mcp")

    async def call_tool(self, tool, args):
        if tool == "whoami":
            self.factory.whoami_calls += 1
            if self.factory.whoami_error is not None:
                raise self.factory.whoami_error
            return _res(json.dumps(self.factory.whoami))
        self.factory.calls.append((tool, dict(args)))
        if self.factory.delay:
            await asyncio.sleep(self.factory.delay)
        if self.factory.fail_calls:
            self.factory.fail_calls -= 1
            raise RuntimeError("transport boom")
        if tool == "ping":
            return _res("pong fake")
        if tool == "list_inbox":
            if args.get("unread_only"):
                return _res(json.dumps(self.factory.unread))
            return _res(json.dumps(self.factory.all_rows))
        if tool == "post_message":
            return _res(json.dumps({"id": "fake1234", "status": "posted"}))
        if tool == "ack_message":
            return _res(json.dumps({"id": args["message_id"],
                                    "status": "acked"}))
        raise AssertionError(tool)


class FakeFactory:
    def __init__(self):
        self.inits = 0
        self.calls = []
        self.whoami_calls = 0
        self.whoami_error = None
        # Server-derived assertion; default legacy admin. Principal
        # tests override with their principal's assertion.
        self.whoami = {"principal": None, "auth_mode": "admin",
                       "send_to": None, "act_as": None}
        self.fail_init = 0
        self.fail_calls = 0
        self.delay = 0
        self.unread = []
        self.all_rows = [{"id": "a"}, {"id": "b"}]

    @contextlib.asynccontextmanager
    async def __call__(self, url):
        assert "FAKESECRET" in url
        self.inits += 1
        yield FakeSession(self)


def make_core(factory=None, logs=None, **kw):
    factory = factory or FakeFactory()
    secret_calls = []

    def provider():
        secret_calls.append(1)
        return "FAKESECRET"

    core = mc.DaemonCore(secret_provider=provider, session_factory=factory,
                         log_fn=(logs.append if logs is not None else None),
                         **kw)
    return core, factory, secret_calls


class CoreTests(unittest.IsolatedAsyncioTestCase):
    async def test_secret_once_and_session_reuse(self):
        core, factory, secret_calls = make_core()
        for _ in range(3):
            self.assertEqual(await core.call("ping", {}), "pong fake")
        await core.call("post_message", {"body": "x"})
        self.assertEqual(len(secret_calls), 1)
        self.assertEqual(core.ssh_fetch_count, 1)
        self.assertEqual(factory.inits, 1)
        self.assertEqual(core.session_inits, 1)
        await core.close_session()

    async def test_read_retry_after_reconnect(self):
        core, factory, _ = make_core()
        factory.fail_calls = 1
        out = await core.call("list_inbox", {"recipient": "muse"})
        self.assertEqual(json.loads(out), factory.all_rows)
        self.assertEqual(factory.inits, 2)
        self.assertEqual(core.reconnects, 1)
        await core.close_session()

    async def test_post_no_retry_unknown(self):
        core, factory, _ = make_core()
        factory.fail_calls = 1
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("post_message", {"body": "secret-body-marker"})
        self.assertTrue(cm.exception.unknown_outcome)
        self.assertEqual(len(factory.calls), 1)
        self.assertEqual(factory.inits, 1)
        await core.close_session()

    async def test_ack_no_retry_unknown(self):
        core, factory, _ = make_core()
        factory.fail_calls = 1
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("ack_message", {"message_id": "x"})
        self.assertTrue(cm.exception.unknown_outcome)
        self.assertEqual(len(factory.calls), 1)
        await core.close_session()

    async def test_init_failure_post_not_unknown_and_secret_sanitized(self):
        core, factory, _ = make_core()
        factory.fail_init = 1
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("post_message", {"body": "x"})
        self.assertFalse(cm.exception.unknown_outcome)
        self.assertNotIn("FAKESECRET", str(cm.exception))
        await core.close_session()

    async def test_timeout_write_unknown_read_retries(self):
        core, factory, _ = make_core(call_timeout=0.05, list_timeout=0.05)
        factory.delay = 0.3
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("post_message", {"body": "x"})
        self.assertTrue(cm.exception.unknown_outcome)
        self.assertEqual(len(factory.calls), 1)
        await core.close_session()

    async def test_list_read_count(self):
        core, factory, _ = make_core()
        out, total = await core.list_read_count("muse")
        self.assertEqual(json.loads(out), [])
        self.assertEqual(total, 2)
        self.assertEqual(factory.inits, 1)
        await core.close_session()

    async def test_logs_have_no_body_or_secret(self):
        logs = []
        core, factory, _ = make_core(logs=logs)
        await core.call("post_message",
                        {"subject": "subj-marker", "body": "body-marker"})
        joined = "\n".join(logs)
        self.assertNotIn("body-marker", joined)
        self.assertNotIn("subj-marker", joined)
        self.assertNotIn("FAKESECRET", joined)
        await core.close_session()

    async def test_concurrent_calls_serialized_one_session(self):
        core, factory, _ = make_core()
        factory.delay = 0.02
        outs = await asyncio.gather(
            *[core.call("list_inbox", {"recipient": "muse"})
              for _ in range(5)])
        self.assertEqual(len(outs), 5)
        self.assertEqual(factory.inits, 1)
        await core.close_session()


HELPER = r"""
import asyncio, contextlib, json, os, sys, types
os.environ["MAILBOX_DAEMON_SSE"] = "0"  # Neon P2: tests never dial live
sys.path.insert(0, {proto!r})
import mailbox_cli as mc
def _no_sse(*a, **k):
    raise AssertionError("SSE subscriber constructed in daemon test")
mc.SseWakeSubscriber = _no_sse  # assert no outbound SSE in tests
def _res(t):
    return types.SimpleNamespace(content=[types.SimpleNamespace(text=t)])
class S:
    async def initialize(self): pass
    async def call_tool(self, tool, args):
        if tool == "whoami":
            ident = core.identity()
            if ident["auth_mode"] == "principal":
                return _res(json.dumps({{
                    "principal": ident["principal"],
                    "auth_mode": "principal",
                    "send_to": ["dot"], "act_as": []}}))
            return _res(json.dumps({{"principal": None,
                                    "auth_mode": "admin",
                                    "send_to": None, "act_as": None}}))
        if tool == "ping": return _res("pong fake")
        if tool == "list_inbox": return _res("[]")
        return _res(json.dumps({{"status": "ok"}}))
@contextlib.asynccontextmanager
async def factory(url, headers=None):
    yield S()
core = mc.DaemonCore(secret_provider=lambda: "FAKESECRET",
                     sse_secret_provider=lambda r: "PRINCIPAL-" + r,
                     session_factory=factory)
asyncio.run(mc.serve_daemon(core=core))
"""


class SocketTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name) / "rt"
        proto = os.path.dirname(os.path.abspath(__file__))
        self.spawn = [sys.executable, "-c", HELPER.format(proto=proto)]

    def tearDown(self):
        try:
            mc._send_request({"op": "stop"}, d=self.d, timeout=5)
        except Exception:
            pass
        for _ in range(50):
            if not (self.d / "daemon.sock").exists():
                break
            import time as _t
            _t.sleep(0.1)
        self.tmp.cleanup()

    def test_autostart_race_permissions_and_ssh_once(self):
        results, errors = [], []

        def worker():
            try:
                results.append(mc.ensure_daemon(d=self.d,
                                                spawn_cmd=self.spawn))
            except Exception as exc:  # noqa
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(len({r["pid"] for r in results}), 1)
        for _ in range(3):
            resp = mc.daemon_request(
                {"op": "call", "tool": "ping", "args": {}},
                d=self.d, spawn_cmd=self.spawn)
            self.assertEqual(resp["result"], "pong fake")
        st = mc._daemon_status(self.d)
        self.assertEqual(st["ssh_fetch_count"], 1)
        self.assertEqual(st["session_inits"], 1)
        self.assertEqual(st["transport"], "unix")
        self.assertEqual(stat.S_IMODE(os.stat(self.d).st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.d / "daemon.sock").st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.d / "daemon.pid").st_mode), 0o600)

    def test_stale_socket_recovery(self):
        self.d.mkdir(parents=True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(self.d / "daemon.sock"))
        s.close()  # leaves stale socket file
        st = mc.ensure_daemon(d=self.d, spawn_cmd=self.spawn)
        self.assertTrue(st["ok"])
        resp = mc.daemon_request(
            {"op": "call", "tool": "ping", "args": {}},
            d=self.d, spawn_cmd=self.spawn)
        self.assertEqual(resp["result"], "pong fake")

    def test_kill_and_auto_recovery(self):
        st = mc.ensure_daemon(d=self.d, spawn_cmd=self.spawn)
        os.kill(st["pid"], 9)
        # socket file remains, daemon dead: next request restarts it
        resp = mc.daemon_request(
            {"op": "call", "tool": "ping", "args": {}},
            d=self.d, spawn_cmd=self.spawn)
        self.assertEqual(resp["result"], "pong fake")
        st2 = mc._daemon_status(self.d)
        self.assertNotEqual(st2["pid"], st["pid"])
        self.assertEqual(st2["ssh_fetch_count"], 1)


class RawTransportTests(unittest.IsolatedAsyncioTestCase):
    def test_parse_sse_and_json(self):
        sse = ('event: message\n'
               'data: {"jsonrpc":"2.0","method":"notifications/x"}\n\n'
               'event: message\n'
               'data: {"jsonrpc":"2.0","id":7,"result":{"ok":1}}\n\n')
        self.assertEqual(mc._parse_rpc_body(sse, 7)["result"], {"ok": 1})
        self.assertIsNone(mc._parse_rpc_body(sse, 8))
        js = '{"jsonrpc":"2.0","id":3,"result":{"ok":2}}'
        self.assertEqual(mc._parse_rpc_body(js, 3)["result"], {"ok": 2})
        self.assertIsNone(mc._parse_rpc_body("", 3))

    async def test_write_404_never_replayed_read_404_retries(self):
        # A 404 proves nothing about execution: a write meeting one
        # is OUTCOME UNKNOWN after exactly one attempt; only an
        # idempotent read may retry on a fresh session.
        core, factory, _ = make_core()
        orig = FakeSession.call_tool
        state = {"n": 0}

        async def flaky(self, tool, args):
            if tool == "whoami":
                return await orig(self, tool, args)
            state["n"] += 1
            if state["n"] == 1:
                raise mc.McpHttp404Error("mcp HTTP 404")
            return _res(json.dumps({"id": "x", "status": "posted"}))

        FakeSession.call_tool = flaky
        try:
            with self.assertRaises(mc.DaemonCallError) as cm:
                await core.call("post_message", {"body": "x"})
        finally:
            FakeSession.call_tool = orig
        self.assertTrue(cm.exception.unknown_outcome)
        self.assertFalse(cm.exception.session_terminated)
        self.assertEqual(state["n"], 1)          # never replayed
        self.assertEqual(factory.inits, 1)
        await core.close_session()

        core, factory, _ = make_core()
        state = {"n": 0}
        FakeSession.call_tool = flaky
        try:
            out = await core.call("ping", {})
        finally:
            FakeSession.call_tool = orig
        self.assertEqual(json.loads(out)["status"], "posted")
        self.assertEqual(state["n"], 2)          # read retried
        self.assertEqual(factory.inits, 2)       # fresh session
        await core.close_session()


class DotBoundaryTests(unittest.IsolatedAsyncioTestCase):
    def test_is_error_result_text(self):
        res = types.SimpleNamespace(
            isError=True,
            content=[types.SimpleNamespace(text="tool failed")])
        with self.assertRaises(mc.ToolError):
            mc._result_text(res)
        ok = types.SimpleNamespace(
            isError=False,
            content=[types.SimpleNamespace(text="fine")])
        self.assertEqual(mc._result_text(ok), "fine")

    async def test_sdk_is_error_write_no_retry_known_outcome(self):
        core, factory, _ = make_core()
        orig = FakeSession.call_tool
        state = {"n": 0}

        async def tool_err(self, tool, args):
            if tool == "whoami":
                return await orig(self, tool, args)
            state["n"] += 1
            return types.SimpleNamespace(
                isError=True,
                content=[types.SimpleNamespace(text="rejected")])

        FakeSession.call_tool = tool_err
        try:
            with self.assertRaises(mc.DaemonCallError) as cm:
                await core.call("post_message", {"body": "x"})
        finally:
            FakeSession.call_tool = orig
        self.assertTrue(cm.exception.tool_error)
        self.assertFalse(cm.exception.unknown_outcome)
        self.assertEqual(state["n"], 1)  # executed: never auto-retry
        await core.close_session()

    async def test_raw_is_error_raises_tool_error(self):
        s = mc.RawMcpSession("https://example.invalid/mcp")

        async def fake_rpc(method, params=None, notify=False):
            return {"isError": True,
                    "content": [{"type": "text", "text": "nope"}]}

        s._rpc = fake_rpc
        with self.assertRaises(mc.ToolError):
            await s.call_tool("post_message", {})

    async def test_404_any_body_one_post_unknown_no_replay(self):
        # HTML, unrelated JSON, and session-mentioning JSON 404s are
        # all the same: execution is not disproven, so a post is
        # attempted exactly once and surfaces OUTCOME UNKNOWN.
        import json as json_module
        bodies = [
            "<html><title>404</title>Invalid session</html>",
            '{"error":"no such route"}',
            '{"jsonrpc":"2.0","error":{"message":"Session not found"}}',
            "Session terminated",
        ]
        for body in bodies:
            with self.subTest(body=body[:30]):
                posts = []

                class Resp:
                    def __init__(self, status, payload=b""):
                        self.status_code = status
                        self.headers = {}
                        self._payload = payload

                    async def aread(self):
                        return self._payload

                    async def aiter_lines(self):
                        for line in self._payload.decode().splitlines():
                            yield line

                class Client:
                    @contextlib.asynccontextmanager
                    async def stream(self, method, url, json=None,
                                     headers=None):
                        rpc_method = (json or {}).get("method")
                        if rpc_method == "initialize":
                            yield Resp(200, json_module.dumps({
                                "jsonrpc": "2.0", "id": json["id"],
                                "result": {"protocolVersion":
                                           "2025-03-26"}}).encode())
                        elif rpc_method == "tools/call" and \
                                json["params"]["name"] == "whoami":
                            yield Resp(200, json_module.dumps({
                                "jsonrpc": "2.0", "id": json["id"],
                                "result": {"content": [{
                                    "type": "text",
                                    "text": json_module.dumps({
                                        "principal": None,
                                        "auth_mode": "admin",
                                        "send_to": None,
                                        "act_as": None})}]}}).encode())
                        elif rpc_method == "tools/call":
                            posts.append(json["params"]["name"])
                            yield Resp(404, body.encode())
                        else:  # notifications/initialized
                            yield Resp(202)

                @contextlib.asynccontextmanager
                async def factory(url):
                    session = mc.RawMcpSession(url)
                    session._client = Client()
                    yield session

                core = mc.DaemonCore(
                    secret_provider=lambda: "FAKESECRET",
                    session_factory=factory)
                with self.assertRaises(mc.DaemonCallError) as cm:
                    await core.call("post_message", {"body": "x"})
                self.assertTrue(cm.exception.unknown_outcome)
                self.assertEqual(posts, ["post_message"])  # one post
                await core.close_session()

    def test_truncated_or_malformed_daemon_reply_write_unknown(self):
        # Daemon committed the write, then its reply was truncated /
        # malformed: client must raise DaemonUnknownOutcome (which
        # _run_call never falls back from), after exactly one send.
        replies = [
            b'{"ok":true,"result":"{\\"id\\":\\"x\\"}',   # truncated
            b'{"ok":true,"result":"done"}',              # no newline
            b'{"ok":true,"result":\n',                   # invalid JSON
            b'["ok"]\n',                                 # not an envelope
            b'{"result":"done"}\n',                      # no ok field
            b'',                                         # closed, no reply
        ]
        for reply in replies:
            with self.subTest(reply=reply[:30]):
                tmp = tempfile.TemporaryDirectory()
                d = Path(tmp.name) / "rt"
                d.mkdir(parents=True)
                received = []
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(d / "daemon.sock"))
                srv.listen(1)

                def serve():
                    conn, _ = srv.accept()
                    with conn:
                        data = b""
                        while not data.endswith(b"\n"):
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                        received.append(data)  # write "committed" here
                        if reply:
                            conn.sendall(reply)

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                try:
                    with self.assertRaises(mc.DaemonUnknownOutcome):
                        mc._send_request(
                            {"op": "call", "tool": "post_message",
                             "args": {"body": "x"}},
                            d=d, timeout=5)
                finally:
                    thread.join(5)
                    srv.close()
                    tmp.cleanup()
                self.assertEqual(len(received), 1)  # sent once, no replay

    def test_unknown_outcome_never_direct_fallback(self):
        # _run_call falls back to direct only on DaemonUnavailable;
        # a truncated-reply UnknownOutcome must propagate untouched.
        orig_daemon, orig_direct = mc.call_via_daemon, mc.call
        direct_calls = []

        def boom(tool, args):
            raise mc.DaemonUnknownOutcome("truncated reply")

        async def direct(tool, args):
            direct_calls.append(tool)
            return "direct"

        mc.call_via_daemon, mc.call = boom, direct
        try:
            with self.assertRaises(mc.DaemonUnknownOutcome):
                mc._run_call("post_message", {"body": "x"}, direct=False)
        finally:
            mc.call_via_daemon, mc.call = orig_daemon, orig_direct
        self.assertEqual(direct_calls, [])

    def test_send_error_after_connect_write_unknown_read_unavailable(self):
        orig_socket = mc.socket.socket

        class BoomSocket:
            def settimeout(self, t):
                pass

            def connect(self, path):
                pass

            def sendall(self, payload):
                raise BrokenPipeError("boom")

            def close(self):
                pass

        mc.socket.socket = lambda *a, **k: BoomSocket()
        try:
            with self.assertRaises(mc.DaemonUnknownOutcome):
                mc._send_request(
                    {"op": "call", "tool": "post_message", "args": {}},
                    d="/nonexistent-rt")
            with self.assertRaises(mc.DaemonUnavailable):
                mc._send_request(
                    {"op": "call", "tool": "ping", "args": {}},
                    d="/nonexistent-rt")
        finally:
            mc.socket.socket = orig_socket


class UnterminatedLineTests(unittest.TestCase):
    def test_eof_without_newline_not_dispatched(self):
        tmp = tempfile.TemporaryDirectory()
        d = Path(tmp.name) / "rt"
        proto = os.path.dirname(os.path.abspath(__file__))
        spawn = [sys.executable, "-c", HELPER.format(proto=proto)]
        try:
            mc.ensure_daemon(d=d, spawn_cmd=spawn)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(str(d / "daemon.sock"))
            # Complete JSON write request, but no trailing newline + EOF
            s.sendall(json.dumps(
                {"op": "call", "tool": "post_message",
                 "args": {"body": "x"}}).encode())
            s.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            s.close()
            resp = json.loads(data)
            self.assertFalse(resp["ok"])
            self.assertIn("unterminated", resp["error"])
            st = mc._daemon_status(d)
            self.assertEqual(st["calls"], 0)  # never dispatched
        finally:
            try:
                mc._send_request({"op": "stop"}, d=d, timeout=5)
            except Exception:
                pass
            tmp.cleanup()


class CompatTests(unittest.TestCase):
    def test_uid_authorized(self):
        self.assertTrue(mc._uid_authorized(os.getuid()))
        self.assertFalse(mc._uid_authorized(os.getuid() + 12345))
        self.assertFalse(mc._uid_authorized(None))

    def test_list_args_legacy_and_new(self):
        a = types.SimpleNamespace(recipient=" Muse ", all=False, limit=None,
                                  offset=0, include_body=None, newest=False,
                                  sender="", archive=False)
        self.assertEqual(mc._list_args(a),
                         {"recipient": "muse", "unread_only": True,
                          "limit": 1000, "include_body": False,
                          "newest_first": False})
        self.assertTrue(mc._list_is_default(a))
        a.all, a.limit, a.include_body, a.newest = True, 5, False, True
        self.assertEqual(mc._list_args(a),
                         {"recipient": "muse", "unread_only": False,
                          "limit": 5, "include_body": False,
                          "newest_first": True,
                          "include_archive": True})
        self.assertFalse(mc._list_is_default(a))

    def test_identity_defaults_follow_configured_principal(self):
        # Issue #25: list --recipient / post+send-file --sender must
        # default to the configured principal, not hardcoded "muse".
        parse = mc._build_parser().parse_args
        with mock.patch.dict(os.environ,
                             {"MAILBOX_RECIPIENT": " Dot "}):
            os.environ.pop("MAILBOX_SSE_RECIPIENT", None)
            a = mc._resolve_identity_defaults(parse(["list"]))
            self.assertEqual(a.recipient, "dot")
            a = mc._resolve_identity_defaults(
                parse(["post", "--subject", "s"]))
            self.assertEqual(a.sender, "dot")
            self.assertEqual(a.recipient, "gemini")  # destination kept
            a = mc._resolve_identity_defaults(
                parse(["send-file", "f.bin", "--subject", "s"]))
            self.assertEqual(a.sender, "dot")
            self.assertEqual(a.recipient, "dot")  # destination kept
            # Explicit argument still wins over configured identity.
            a = mc._resolve_identity_defaults(
                parse(["list", "--recipient", "muse"]))
            self.assertEqual(a.recipient, "muse")
            a = mc._resolve_identity_defaults(
                parse(["post", "--subject", "s", "--sender", "mia"]))
            self.assertEqual(a.sender, "mia")

    def test_identity_defaults_backcompat_muse_without_env(self):
        parse = mc._build_parser().parse_args
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAILBOX_RECIPIENT", None)
            os.environ.pop("MAILBOX_SSE_RECIPIENT", None)
            a = mc._resolve_identity_defaults(parse(["list"]))
            self.assertEqual(a.recipient, "muse")
            a = mc._resolve_identity_defaults(
                parse(["post", "--subject", "s"]))
            self.assertEqual(a.sender, "muse")

    def test_sanitize(self):
        s = mc._sanitize("GET https://mailbox.halotec.my.id/abc123/mcp "
                         "failed abc123", "abc123")
        self.assertNotIn("abc123", s)


class SseSubscriberTests(unittest.IsolatedAsyncioTestCase):
    async def test_parse_dedupe_wake_files_no_secret(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            logs = []

            async def provider():
                return "FAKESECRET"

            sub = mc.SseWakeSubscriber(provider, td,
                                       log_fn=logs.append)
            payload = json.dumps({"message_id": "abc12345",
                                  "recipient": "muse", "sender": "varza",
                                  "created_at": "2026-12-25T14:00:00+00:00"})
            self.assertTrue(sub.handle_event("message", payload))
            self.assertFalse(sub.handle_event("message", payload))  # dupe
            self.assertFalse(sub.handle_event("ready", payload))
            self.assertFalse(sub.handle_event("message", "not json"))
            events = (Path(td) / "events.jsonl").read_text().splitlines()
            self.assertEqual(len(events), 1)
            rec = json.loads(events[0])
            self.assertEqual(rec["message_id"], "abc12345")
            self.assertEqual(rec["sender"], "varza")
            latest = json.loads((Path(td) / "latest.json").read_text())
            self.assertEqual(latest["message_id"], "abc12345")
            for name in ("events.jsonl", "latest.json"):
                mode = (Path(td) / name).stat().st_mode & 0o777
                self.assertEqual(mode, 0o600, name)
                self.assertNotIn("FAKESECRET",
                                 (Path(td) / name).read_text())
            st = sub.status()
            self.assertEqual(st["sse_events_seen"], 1)
            self.assertIsNotNone(st["sse_last_event_at"])
            # dedupe survives restart via events.jsonl tail
            sub2 = mc.SseWakeSubscriber(provider, td)
            self.assertFalse(sub2.handle_event("message", payload))

    async def test_reconnect_backoff_and_404_degrade(self):
        import contextlib, tempfile
        with tempfile.TemporaryDirectory() as td:
            attempts = []
            waits = []
            stop = asyncio.Event()
            lines_ok = [
                "event: ready", 'data: {"recipient": "muse"}', "",
                ": heartbeat",
                "event: message",
                'data: {"message_id": "m1", "recipient": "muse", '
                '"sender": "varza", "created_at": "t"}', "",
                "event: message",
                'data: {"message_id": "m1", "recipient": "muse", '
                '"sender": "varza", "created_at": "t"}', "",
            ]
            script = [(404, []), (500, []), (200, lines_ok)]

            @contextlib.asynccontextmanager
            async def transport(url, headers=None):
                attempts.append((url, headers or {}))
                status, lines = script[len(attempts) - 1]

                async def gen():
                    for line in lines:
                        yield line
                yield status, gen()

            async def fake_sleep(seconds, stop_event):
                waits.append(seconds)
                if len(waits) >= 3:
                    stop_event.set()

            async def provider():
                return "FAKESECRET"

            sub = mc.SseWakeSubscriber(
                provider, td, transport=transport, sleep=fake_sleep,
                backoff_base=1.0, backoff_cap=60.0, not_found_delay=120.0)
            await asyncio.wait_for(sub.run(stop), 5)
            self.assertEqual(len(attempts), 3)
            # Neon P2: bearer-only by default, secret never in URL
            for url, hdrs in attempts:
                self.assertNotIn("FAKESECRET", url)
                self.assertTrue(
                    hdrs.get("Authorization", "").startswith("Bearer "))
            # 404 slow retry, then backoff 1s, reset after connect
            self.assertEqual(waits, [120.0, 1.0, 1.0])
            self.assertEqual(sub.events_seen, 1)  # dupe m1 deduped
            latest = json.loads((Path(td) / "latest.json").read_text())
            self.assertTrue(latest["catchup_needed"])  # after reconnect
            self.assertGreaterEqual(latest["sse_reconnects"], 1)
            self.assertNotIn("FAKESECRET", json.dumps(latest))
            self.assertFalse(sub.connected)
            self.assertGreaterEqual(sub.reconnects, 1)

    async def _run_scripted(self, td, script, stop_after_waits=1,
                            **kw):
        attempts, waits, stop = [], [], asyncio.Event()

        @contextlib.asynccontextmanager
        async def transport(url, headers=None):
            attempts.append((url, headers or {}))
            status, lines = script[min(len(attempts) - 1,
                                        len(script) - 1)]

            async def gen():
                for line in lines:
                    yield line
            yield status, gen()

        async def fake_sleep(seconds, stop_event):
            waits.append(seconds)
            if len(waits) >= stop_after_waits:
                stop_event.set()

        async def provider():
            return "FAKESECRET"

        sub = mc.SseWakeSubscriber(provider, td, transport=transport,
                                   sleep=fake_sleep, **kw)
        await asyncio.wait_for(sub.run(stop), 5)
        return sub, attempts, waits

    async def test_quiet_reconnect_marks_latest_catchup(self):
        # P3 PR5: reconnect with NO following message must still
        # flip latest.json catchup_needed, preserving last record.
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            lines_m1 = [
                "event: ready", 'data: {"recipient": "muse"}', "",
                ": heartbeat",
                "event: message",
                'data: {"message_id": "m1", "recipient": "muse", '
                '"sender": "varza", "created_at": "t"}', "",
            ]
            lines_quiet = [
                "event: ready", 'data: {"recipient": "muse"}', "",
                ": heartbeat",
            ]
            sub, attempts, waits = await self._run_scripted(
                td, [(200, lines_m1), (200, lines_quiet)],
                stop_after_waits=2)
            self.assertEqual(len(attempts), 2)
            self.assertEqual(sub.events_seen, 1)
            self.assertTrue(sub.status()["sse_catchup_needed"])
            latest = json.loads((Path(td) / "latest.json").read_text())
            self.assertEqual(latest["message_id"], "m1")
            self.assertEqual(latest["sender"], "varza")
            self.assertTrue(latest["catchup_needed"])
            self.assertGreaterEqual(latest["sse_reconnects"], 1)
            self.assertIn("reconnected_at", latest)
            self.assertNotIn("FAKESECRET", json.dumps(latest))
            events = (Path(td) / "events.jsonl").read_text().splitlines()
            self.assertEqual(len(events), 1)  # marker is not an event
            mode = (Path(td) / "latest.json").stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

    async def test_quiet_reconnect_marker_without_prior_latest(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            lines_quiet = [
                "event: ready", 'data: {"recipient": "muse"}', "",
                ": heartbeat",
            ]
            sub, attempts, waits = await self._run_scripted(
                td, [(500, []), (200, lines_quiet)],
                stop_after_waits=2)
            self.assertEqual(len(attempts), 2)
            self.assertEqual(sub.events_seen, 0)
            latest = json.loads((Path(td) / "latest.json").read_text())
            self.assertIsNone(latest["message_id"])
            self.assertEqual(latest["recipient"], "muse")
            self.assertTrue(latest["catchup_needed"])
            self.assertIn("reconnected_at", latest)
            self.assertNotIn("FAKESECRET", json.dumps(latest))
            self.assertFalse((Path(td) / "events.jsonl").exists())

    async def test_auth_401_403_terminal_never_secret_url_fallback(self):
        import tempfile
        for status in (401, 403):
            with tempfile.TemporaryDirectory() as td:
                logs = []
                sub, attempts, waits = await self._run_scripted(
                    td, [(status, [])], path_compat=True,
                    log_fn=logs.append)
                # Terminal: one bearer attempt, no secret-in-URL
                # fallback, no retry wait, auth state visible.
                self.assertEqual(len(attempts), 1, status)
                self.assertNotIn("FAKESECRET", attempts[0][0])
                self.assertEqual(
                    attempts[0][1].get("Authorization"),
                    "Bearer FAKESECRET")
                self.assertEqual(waits, [])
                self.assertEqual(sub.auth_failed, status)
                self.assertEqual(sub.status()["sse_auth_failed"], status)
                self.assertNotIn("FAKESECRET", "\n".join(logs))

    async def test_ready_only_stream_does_not_reset_backoff(self):
        import tempfile
        ready = ["event: ready", 'data: {"recipient": "muse"}', ""]
        with tempfile.TemporaryDirectory() as td:
            _sub, attempts, waits = await self._run_scripted(
                td, [(200, ready), (200, ready), (200, ready)],
                stop_after_waits=3)
            self.assertEqual(len(attempts), 3)
            # Ready alone is not healthy: backoff keeps doubling.
            self.assertEqual(waits, [1.0, 2.0, 4.0])

    async def test_path_compat_opt_in_404_only_and_recipient_env(self):
        import tempfile
        lines_ok = ["event: ready", 'data: {"recipient": "dot"}', ""]
        with tempfile.TemporaryDirectory() as td:
            _sub, attempts, _waits = await self._run_scripted(
                td, [(404, []), (200, lines_ok)], path_compat=True,
                recipient="dot")
            self.assertEqual(len(attempts), 2)
            self.assertNotIn("FAKESECRET", attempts[0][0])
            self.assertIn("recipient=dot", attempts[0][0])
            self.assertIn("/FAKESECRET/events/stream", attempts[1][0])
        old = os.environ.get("MAILBOX_RECIPIENT")
        os.environ["MAILBOX_RECIPIENT"] = "dot"
        try:
            with tempfile.TemporaryDirectory() as td:
                async def provider():
                    return "FAKESECRET"
                sub = mc.SseWakeSubscriber(provider, td)
                self.assertEqual(sub._recipient, "dot")
                self.assertFalse(sub._path_compat)
        finally:
            if old is None:
                os.environ.pop("MAILBOX_RECIPIENT", None)
            else:
                os.environ["MAILBOX_RECIPIENT"] = old

    async def test_core_status_sse_fields(self):
        core = mc.DaemonCore(secret_provider=lambda: "FAKESECRET",
                             session_factory=FakeFactory())
        st = core.status()
        self.assertFalse(st["sse_connected"])
        self.assertIsNone(st["sse_last_event_at"])
        self.assertEqual(st["sse_reconnects"], 0)


class PrincipalSecretTests(unittest.IsolatedAsyncioTestCase):
    """SSE bearer must be the recipient principal secret, never the
    admin MAILBOX_PATH_SECRET (that mismatch was the live 401)."""

    def test_env_override_wins_over_ssh(self):
        env = {"MAILBOX_SSE_SECRET": "ENV-SSE-SECRET",
               "MAILBOX_PRINCIPAL_SECRET": "ENV-PRINCIPAL-SECRET"}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(mc.subprocess, "run",
                                  side_effect=AssertionError("ssh")):
            self.assertEqual(mc.fetch_principal_secret("muse"),
                             "ENV-SSE-SECRET")
            os.environ.pop("MAILBOX_SSE_SECRET")
            self.assertEqual(mc.fetch_principal_secret("muse"),
                             "ENV-PRINCIPAL-SECRET")

    def test_ssh_parses_only_recipient_entry_server_side(self):
        seen = {}

        def fake_run(argv, **kw):
            seen["argv"] = argv
            seen["input"] = kw.get("input")
            return types.SimpleNamespace(stdout="MUSE-PRINCIPAL\n",
                                         stderr="")

        with mock.patch.dict(os.environ, {}, clear=False), \
                mock.patch.object(mc.subprocess, "run", fake_run):
            os.environ.pop("MAILBOX_SSE_SECRET", None)
            os.environ.pop("MAILBOX_PRINCIPAL_SECRET", None)
            self.assertEqual(mc.fetch_principal_secret("muse"),
                             "MUSE-PRINCIPAL")
        self.assertTrue(seen["argv"][-1].endswith("python3 - muse"))
        self.assertIn("MAILBOX_PRINCIPAL_SECRETS_JSON", seen["input"])
        self.assertNotIn("MAILBOX_PATH_SECRET", seen["input"])
        self.assertNotIn("MUSE-PRINCIPAL", " ".join(seen["argv"]))

    def test_remote_script_prints_only_own_secret(self):
        roster = {"muse": {"secret": "muse-secret-value-0123456789"},
                  "dot": {"secret": "dot-secret-value-0123456789"}}
        for quoted in (False, True):
            with tempfile.TemporaryDirectory() as td:
                env_path = Path(td) / "mailbox.env"
                raw = json.dumps(roster)
                if quoted:
                    raw = "'" + raw + "'"
                env_path.write_text(
                    "MAILBOX_PATH_SECRET=admin-secret-value\n"
                    f"MAILBOX_PRINCIPAL_SECRETS_JSON={raw}\n")
                out = subprocess.run(
                    [sys.executable, "-c", mc._PRINCIPAL_SECRET_SCRIPT,
                     "muse", str(env_path)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout.strip(),
                                 "muse-secret-value-0123456789")
                self.assertNotIn("dot-secret", out.stdout + out.stderr)
                self.assertNotIn("admin-secret", out.stdout + out.stderr)
                missing = subprocess.run(
                    [sys.executable, "-c", mc._PRINCIPAL_SECRET_SCRIPT,
                     "gemini", str(env_path)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(missing.returncode, 1)
                self.assertNotIn("secret-value",
                                 missing.stdout + missing.stderr)

    def test_invalid_recipient_rejected_before_ssh(self):
        with mock.patch.dict(os.environ, {}, clear=False), \
                mock.patch.object(mc.subprocess, "run",
                                  side_effect=AssertionError("ssh")):
            os.environ.pop("MAILBOX_SSE_SECRET", None)
            os.environ.pop("MAILBOX_PRINCIPAL_SECRET", None)
            with self.assertRaises(RuntimeError):
                mc.fetch_principal_secret("muse;rm -rf /")

    async def test_core_separates_mcp_admin_from_sse_principal(self):
        urls = []

        @contextlib.asynccontextmanager
        async def factory(url):
            urls.append(url)
            yield FakeSession(FakeFactory())

        sse_calls = []

        def sse_provider(recipient):
            sse_calls.append(recipient)
            return "PRINCIPAL-" + recipient

        core = mc.DaemonCore(secret_provider=lambda: "ADMIN-PATH-SECRET",
                             sse_secret_provider=sse_provider,
                             session_factory=factory)
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertIn("/ADMIN-PATH-SECRET/mcp", urls[0])
        self.assertNotIn("PRINCIPAL", urls[0])  # MCP unchanged
        self.assertEqual(await core.ensure_sse_secret("muse"),
                         "PRINCIPAL-muse")
        self.assertEqual(await core.ensure_sse_secret("muse"),
                         "PRINCIPAL-muse")
        self.assertEqual(sse_calls, ["muse"])  # cached, memory only
        self.assertEqual(core.ssh_fetch_count, 1)  # MCP fetch only
        await core.close_session()

    async def test_subscriber_bearer_is_principal_not_admin(self):
        with tempfile.TemporaryDirectory() as td:
            attempts, logs = [], []

            @contextlib.asynccontextmanager
            async def transport(url, headers=None):
                attempts.append((url, headers or {}))

                async def gen():
                    if False:
                        yield ""
                yield 401, gen()

            core = mc.DaemonCore(
                secret_provider=lambda: "ADMIN-PATH-SECRET",
                sse_secret_provider=lambda r: "PRINCIPAL-" + r,
                session_factory=FakeFactory())
            sub = mc.SseWakeSubscriber(
                lambda: core.ensure_sse_secret("muse"), td,
                recipient="muse", transport=transport,
                log_fn=logs.append)
            await asyncio.wait_for(sub.run(asyncio.Event()), 5)
            self.assertEqual(len(attempts), 1)
            self.assertEqual(attempts[0][1].get("Authorization"),
                             "Bearer PRINCIPAL-muse")
            self.assertNotIn("ADMIN-PATH-SECRET",
                             attempts[0][0] + "\n".join(logs))
            self.assertNotIn("PRINCIPAL-muse",
                             attempts[0][0] + "\n".join(logs))
            self.assertEqual(sub.auth_failed, 401)



class McpPrincipalModeTests(unittest.IsolatedAsyncioTestCase):
    """Opt-in Bearer-principal MCP session (compat0/admin0 client half)."""

    def test_endpoint_principal_no_secret_in_url(self):
        url, headers = mc.mcp_endpoint(
            secret_provider=lambda: "ADMINPATH",
            principal_provider=lambda: "PRINCIPALSECRET",
            principal=True)
        self.assertEqual(url, "https://mailbox.halotec.my.id/mcp")
        self.assertEqual(headers,
                         {"Authorization": "Bearer PRINCIPALSECRET"})
        self.assertNotIn("PRINCIPALSECRET", url)
        self.assertNotIn("ADMINPATH", url + str(headers))

    def test_endpoint_legacy_default_unchanged(self):
        url, headers = mc.mcp_endpoint(
            secret_provider=lambda: "ADMINPATH",
            principal_provider=lambda: "PRINCIPALSECRET",
            principal=False)
        self.assertEqual(
            url, "https://mailbox.halotec.my.id/ADMINPATH/mcp")
        self.assertIsNone(headers)

    def test_endpoint_principal_failure_no_admin_fallback(self):
        def boom():
            raise RuntimeError("principal secret unavailable")
        admin_calls = []
        with self.assertRaises(RuntimeError):
            mc.mcp_endpoint(
                secret_provider=lambda: admin_calls.append(1),
                principal_provider=boom, principal=True)
        self.assertEqual(admin_calls, [])

    def test_env_flag_parsing(self):
        for value, want in (("1", True), ("true", True), ("yes", True),
                            ("0", False), ("", False), ("no", False)):
            with mock.patch.dict(os.environ,
                                 {"MAILBOX_MCP_PRINCIPAL": value}):
                self.assertEqual(mc.mcp_principal_mode(), want, value)

    def test_sanitize_strips_bearer(self):
        out = mc._sanitize("Authorization: Bearer abc123secret failed")
        self.assertNotIn("abc123secret", out)

    async def test_daemon_principal_session_bearer_no_admin_fetch(self):
        seen = {}
        fake = FakeFactory()
        fake.whoami = {"principal": "muse", "auth_mode": "principal",
                       "send_to": ["dot"], "act_as": []}

        @contextlib.asynccontextmanager
        async def factory(url, headers=None):
            seen["url"] = url
            seen["headers"] = headers
            yield FakeSession(fake)

        admin_calls = []
        core = mc.DaemonCore(
            secret_provider=lambda: admin_calls.append(1) or "ADMINPATH",
            sse_secret_provider=lambda r: "PRINCIPAL-" + r,
            session_factory=factory, mcp_principal=True)
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertEqual(seen["url"], "https://mailbox.halotec.my.id/mcp")
        self.assertEqual(seen["headers"],
                         {"Authorization": "Bearer PRINCIPAL-muse"})
        self.assertEqual(admin_calls, [])
        self.assertEqual(core.ssh_fetch_count, 0)
        await core.close_session()

    async def test_daemon_legacy_session_unchanged(self):
        core, factory, secret_calls = make_core()
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertEqual(len(secret_calls), 1)  # admin path fetch, as before
        await core.close_session()

    def test_raw_session_merges_auth_header(self):
        sess = mc.RawMcpSession(
            "https://mailbox.halotec.my.id/mcp",
            headers={"Authorization": "Bearer PRINCIPALSECRET"})
        h = sess._headers()
        self.assertEqual(h["Authorization"], "Bearer PRINCIPALSECRET")
        self.assertEqual(h["Content-Type"], "application/json")

class DaemonIdentityTests(unittest.TestCase):
    """Dot PR9 R1 P1: warm daemon auth mode/principal must never be
    silently reused across identities; no wrong-mode tool call."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name) / "rt"
        proto = os.path.dirname(os.path.abspath(__file__))
        self.spawn = [sys.executable, "-c", HELPER.format(proto=proto)]

    def tearDown(self):
        try:
            mc._send_request({"op": "stop"}, d=self.d, timeout=5)
        except Exception:
            pass
        for _ in range(50):
            if not (self.d / "daemon.sock").exists():
                break
            import time as _t
            _t.sleep(0.1)
        self.tmp.cleanup()

    def _ping(self):
        return mc.daemon_request(
            {"op": "call", "tool": "ping", "args": {}},
            d=self.d, spawn_cmd=self.spawn)

    def test_warm_legacy_refused_for_principal_cli(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAILBOX_MCP_PRINCIPAL", None)
            os.environ.pop("MAILBOX_RECIPIENT", None)
            os.environ.pop("MAILBOX_SSE_RECIPIENT", None)
            st = mc.ensure_daemon(d=self.d, spawn_cmd=self.spawn)
            self.assertEqual(st["auth_mode"], "legacy")
            self.assertIsNone(st["principal"])
            self.assertEqual(self._ping()["result"], "pong fake")
            calls_before = mc._daemon_status(self.d)["calls"]
            os.environ["MAILBOX_MCP_PRINCIPAL"] = "1"
            with self.assertRaises(mc.DaemonIdentityMismatch) as cm:
                self._ping()
            self.assertIn("daemon-restart", str(cm.exception))
            # No wrong-mode (admin-scoped) tool call was dispatched.
            self.assertEqual(mc._daemon_status(self.d)["calls"],
                             calls_before)

    def test_warm_principal_refused_for_legacy_and_other_principal(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ["MAILBOX_MCP_PRINCIPAL"] = "1"
            os.environ["MAILBOX_RECIPIENT"] = " Muse "
            os.environ.pop("MAILBOX_SSE_RECIPIENT", None)
            st = mc.ensure_daemon(d=self.d, spawn_cmd=self.spawn)
            self.assertEqual(st["auth_mode"], "principal")
            self.assertEqual(st["principal"], "muse")  # normalized
            self.assertEqual(self._ping()["result"], "pong fake")
            calls_before = mc._daemon_status(self.d)["calls"]
            os.environ["MAILBOX_RECIPIENT"] = "dot"  # other principal
            with self.assertRaises(mc.DaemonIdentityMismatch):
                self._ping()
            os.environ.pop("MAILBOX_MCP_PRINCIPAL")  # reverse: legacy
            os.environ["MAILBOX_RECIPIENT"] = "muse"
            with self.assertRaises(mc.DaemonIdentityMismatch):
                self._ping()
            self.assertEqual(mc._daemon_status(self.d)["calls"],
                             calls_before)

    def test_dispatch_rejects_missing_or_wrong_identity(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAILBOX_MCP_PRINCIPAL", None)
            mc.ensure_daemon(d=self.d, spawn_cmd=self.spawn)
            for req in ({"op": "call", "tool": "ping", "args": {}},
                        {"op": "call", "tool": "ping", "args": {},
                         "identity": {"auth_mode": "principal",
                                      "principal": "muse"}},
                        {"op": "list_read_count", "recipient": "muse",
                         "identity": {"auth_mode": "principal",
                                      "principal": "muse"}}):
                resp = mc._send_request(req, d=self.d, timeout=5)
                self.assertFalse(resp["ok"], req)
                self.assertFalse(resp["unknown_outcome"])
                self.assertEqual(resp["auth_mode"], "legacy")
            self.assertEqual(mc._daemon_status(self.d)["calls"], 0)

    def test_old_daemon_without_identity_never_reused(self):
        # Fake old daemon: status has no auth_mode/principal. Client
        # must refuse before sending any call op.
        self.d.mkdir(parents=True)
        ops = []
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.d / "daemon.sock"))
        srv.listen(5)
        srv.settimeout(10)

        def serve():
            try:
                while True:
                    conn, _ = srv.accept()
                    data = b""
                    while not data.endswith(b"\n"):
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    if not data:
                        conn.close()
                        continue
                    req = json.loads(data)
                    ops.append(req.get("op"))
                    conn.sendall(b'{"ok": true, "pid": 4242, '
                                 b'"warmup_done": true}\n')
                    conn.close()
            except Exception:
                pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("MAILBOX_MCP_PRINCIPAL", None)
                with self.assertRaises(mc.DaemonIdentityMismatch):
                    mc.ensure_daemon(d=self.d, spawn_cmd=self.spawn)
            self.assertEqual(ops, ["status"])  # no call dispatched
        finally:
            srv.close()

    def test_identity_shape_no_secret(self):
        with mock.patch.dict(os.environ,
                             {"MAILBOX_MCP_PRINCIPAL": "1",
                              "MAILBOX_RECIPIENT": " Muse "}):
            os.environ.pop("MAILBOX_SSE_RECIPIENT", None)
            self.assertEqual(mc.daemon_identity(),
                             {"auth_mode": "principal",
                              "principal": "muse",
                              "origin": "https://mailbox.halotec.my.id",
                              "identity_protocol":
                                  mc.IDENTITY_PROTOCOL,
                              "expected_scope": None})
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAILBOX_MCP_PRINCIPAL", None)
            self.assertEqual(mc.daemon_identity(),
                             {"auth_mode": "legacy", "principal": None,
                              "origin": "https://mailbox.halotec.my.id",
                              "identity_protocol":
                                  mc.IDENTITY_PROTOCOL,
                              "expected_scope": None})
        core = mc.DaemonCore(secret_provider=lambda: "FAKESECRET",
                             session_factory=FakeFactory(),
                             mcp_principal=True,
                             principal_identity=" Muse ")
        st = core.status()
        self.assertEqual(st["auth_mode"], "principal")
        self.assertEqual(st["principal"], "muse")
        self.assertEqual(st["origin"], "https://mailbox.halotec.my.id")
        self.assertNotIn("FAKESECRET", json.dumps(st))


class AuthenticatedIdentityTests(unittest.IsolatedAsyncioTestCase):
    """Issue #12: declared identity is not authenticated identity.
    Every session exact-matches the server whoami assertion before
    dispatch; stale override for another principal is terminal."""

    def _principal_core(self, factory):
        return mc.DaemonCore(
            secret_provider=lambda: "ADMINPATH",
            sse_secret_provider=lambda r: "PRINCIPAL-" + r,
            session_factory=factory, mcp_principal=True,
            principal_identity="muse")

    async def test_stale_override_wrong_principal_terminal(self):
        # Configured muse, credential actually authenticates as dot:
        # no tool dispatch, no retry, known non-execution.
        factory = FakeFactory()
        factory.whoami = {"principal": "dot", "auth_mode": "principal",
                          "send_to": ["muse"], "act_as": []}

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            factory.inits += 1
            yield FakeSession(factory)

        core = self._principal_core(fac)
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("get_message", {"message_id": "x"})
        self.assertTrue(cm.exception.identity_mismatch)
        self.assertFalse(cm.exception.unknown_outcome)
        self.assertEqual(factory.calls, [])       # nothing dispatched
        self.assertEqual(factory.whoami_calls, 1)  # no retry
        self.assertEqual(factory.inits, 1)
        await core.close_session()

    async def test_admin_credential_refused_for_principal(self):
        factory = FakeFactory()  # whoami defaults to admin assertion

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            yield FakeSession(factory)

        core = self._principal_core(fac)
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("list_inbox", {"recipient": "muse"})
        self.assertTrue(cm.exception.identity_mismatch)
        self.assertEqual(factory.calls, [])
        await core.close_session()

    async def test_principal_credential_refused_for_legacy(self):
        core, factory, _ = make_core()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": ["dot"], "act_as": []}
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("ping", {})
        self.assertTrue(cm.exception.identity_mismatch)
        self.assertEqual(factory.calls, [])
        await core.close_session()

    async def test_whoami_unavailable_old_server_terminal(self):
        core, factory, _ = make_core()
        factory.whoami_error = RuntimeError("unknown tool: whoami")
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("list_inbox", {"recipient": "muse"})
        self.assertTrue(cm.exception.identity_mismatch)
        self.assertFalse(cm.exception.unknown_outcome)
        self.assertEqual(factory.calls, [])
        self.assertEqual(factory.whoami_calls, 1)  # read not retried
        await core.close_session()

    async def test_malformed_scope_refused(self):
        factory = FakeFactory()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": "dot", "act_as": []}

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            yield FakeSession(factory)

        core = self._principal_core(fac)
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("ping", {})
        self.assertTrue(cm.exception.identity_mismatch)
        self.assertEqual(factory.calls, [])
        await core.close_session()

    async def test_matching_principal_dispatches_and_status(self):
        factory = FakeFactory()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": ["dot", "gemini"], "act_as": []}

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            yield FakeSession(factory)

        core = self._principal_core(fac)
        self.assertEqual(await core.call("ping", {}), "pong fake")
        st = core.status()
        self.assertEqual(st["server_auth_mode"], "principal")
        self.assertEqual(st["server_principal"], "muse")
        await core.close_session()
        self.assertIsNone(core.status()["server_principal"])

    async def test_direct_mode_mismatch_terminal_no_retry(self):
        calls = []

        class Sess:
            async def initialize(self):
                pass

            async def call_tool(self, tool, args):
                calls.append(tool)
                if tool == "whoami":
                    return _res(json.dumps({
                        "principal": "dot", "auth_mode": "principal",
                        "send_to": ["muse"], "act_as": []}))
                return _res("[]")

        @contextlib.asynccontextmanager
        async def fake_session(url, headers=None):
            yield Sess()

        env = {"MAILBOX_MCP_PRINCIPAL": "1",
               "MAILBOX_RECIPIENT": "muse",
               "MAILBOX_PRINCIPAL_SECRET": "STALE-OVERRIDE"}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(mc, "_mcp_session", fake_session):
            with self.assertRaises(mc.IdentityAssertionError):
                await mc.call("list_inbox", {"recipient": "muse"})
        self.assertEqual(calls, ["whoami"])  # read never dispatched


    def test_prefix_daemon_without_protocol_refused(self):
        # Dot PR46 P1: declared mode/principal/origin all match but
        # the daemon predates mandatory whoami assertion (no
        # identity_protocol): refused at status check, and a new
        # daemon refuses dispatch lacking the protocol version.
        expected = {"auth_mode": "legacy", "principal": None,
                    "origin": "https://mailbox.halotec.my.id",
                    "identity_protocol": mc.IDENTITY_PROTOCOL,
                    "expected_scope": None}
        old_status = {"auth_mode": "legacy", "principal": None,
                      "origin": "https://mailbox.halotec.my.id"}
        with self.assertRaises(mc.DaemonIdentityMismatch):
            mc._check_daemon_identity(old_status, expected=expected)
        stale = dict(old_status, identity_protocol=1)
        with self.assertRaises(mc.DaemonIdentityMismatch):
            mc._check_daemon_identity(stale, expected=expected)

    async def test_pinned_scope_exact_equality(self):
        # Dot PR46 P2: pinned expected scope must match exactly.
        factory = FakeFactory()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": ["dot", "gemini"], "act_as": []}

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            yield FakeSession(factory)

        with mock.patch.dict(os.environ,
                             {"MAILBOX_EXPECTED_SEND_TO": "dot"}):
            core = self._principal_core(fac)
            self.assertEqual(core.status()["expected_scope"],
                             {"send_to": ["dot"]})
            with self.assertRaises(mc.DaemonCallError) as cm:
                await core.call("ping", {})
            self.assertTrue(cm.exception.identity_mismatch)
            self.assertEqual(factory.calls, [])
            await core.close_session()
        with mock.patch.dict(
                os.environ,
                {"MAILBOX_EXPECTED_SEND_TO": "gemini, dot",
                 "MAILBOX_EXPECTED_ACT_AS": ""}):
            core = self._principal_core(fac)
            self.assertEqual(await core.call("ping", {}), "pong fake")
            await core.close_session()

    async def test_sse_auth_failure_invalidates_principal_session(self):
        # Dot PR46 P2: shared credential definitively rejected by
        # SSE -> MCP session/assertion/cache dropped; next dispatch
        # re-initializes and re-verifies whoami first.
        factory = FakeFactory()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": ["dot"], "act_as": []}

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            factory.inits += 1
            yield FakeSession(factory)

        core = self._principal_core(fac)
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertIsNotNone(core._verified_identity)
        core._sse_auth_failed(401)
        for _ in range(50):
            await asyncio.sleep(0.01)
            if core._session is None:
                break
        self.assertIsNone(core._session)
        self.assertIsNone(core._verified_identity)
        self.assertNotIn("muse", core._sse_secrets)
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertEqual(factory.inits, 2)
        self.assertEqual(factory.whoami_calls, 2)  # re-verified
        await core.close_session()

    async def test_sse_auth_failure_keeps_legacy_session(self):
        # Legacy admin MCP credential differs from SSE principal:
        # SSE rejection must not invalidate the admin session.
        core, factory, _ = make_core()
        self.assertEqual(await core.call("ping", {}), "pong fake")
        core._sse_auth_failed(403)
        await asyncio.sleep(0.05)
        self.assertIsNotNone(core._session)
        self.assertIsNotNone(core._verified_identity)
        await core.close_session()


    async def test_sse_invalidation_ordering_no_stale_dispatch(self):
        factory = FakeFactory()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": ["dot"], "act_as": []}

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            factory.inits += 1
            yield FakeSession(factory)

        core = self._principal_core(fac)
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertEqual(factory.whoami_calls, 1)
        core._sse_auth_failed(401)
        self.assertTrue(core._identity_invalidated)
        try:
            out = await core.call("ping", {})
            self.assertEqual(out, "pong fake")
            self.assertGreaterEqual(factory.whoami_calls, 2)
        except mc.DaemonCallError as exc:
            self.assertTrue(exc.identity_mismatch)
            self.assertFalse(exc.unknown_outcome)
            for _ in range(50):
                await asyncio.sleep(0.01)
                if not core._identity_invalidated:
                    break
            self.assertEqual(await core.call("ping", {}), "pong fake")
            self.assertGreaterEqual(factory.whoami_calls, 2)
        await core.close_session()


    async def test_invalidation_during_session_setup_blocks(self):
        # Dot PR46 R3 P2: invalidation landing mid-initialize (not
        # just warm session) blocks the not-yet-dispatched call.
        factory = FakeFactory()
        factory.whoami = {"principal": "muse",
                          "auth_mode": "principal",
                          "send_to": ["dot"], "act_as": []}
        holder = {}

        class SlowInitSession(FakeSession):
            async def initialize(self):
                holder["core"]._sse_auth_failed(401)

        @contextlib.asynccontextmanager
        async def fac(url, headers=None):
            factory.inits += 1
            if factory.inits == 1:
                yield SlowInitSession(factory)
            else:
                yield FakeSession(factory)

        core = self._principal_core(fac)
        holder["core"] = core
        with self.assertRaises(mc.DaemonCallError) as cm:
            await core.call("ping", {})
        self.assertTrue(cm.exception.identity_mismatch)
        self.assertFalse(cm.exception.unknown_outcome)
        self.assertEqual(factory.calls, [])  # never dispatched
        for _ in range(50):
            await asyncio.sleep(0.01)
            if not core._identity_invalidated:
                break
        self.assertEqual(await core.call("ping", {}), "pong fake")
        self.assertEqual(factory.inits, 2)
        await core.close_session()


class TrustedOriginTests(unittest.TestCase):
    """Issue #13: one validated HTTPS origin for MCP/SSE/files;
    cleartext non-local rejected before any credential fetch;
    loopback http only with explicit dev opt-in; origin mismatch
    between CLI and warm daemon refused."""

    def _env(self, **kw):
        env = {k: v for k, v in os.environ.items()
               if k not in ("MAILBOX_BASE_URL",
                            "MAILBOX_ALLOW_INSECURE_LOOPBACK")}
        env.update(kw)
        return mock.patch.dict(os.environ, env, clear=True)

    def test_cleartext_nonlocal_rejected_before_secret_fetch(self):
        calls = []
        with self._env(MAILBOX_BASE_URL="http://mailbox.example"):
            with self.assertRaises(RuntimeError):
                mc.mcp_endpoint(
                    secret_provider=lambda: calls.append(1) or "S",
                    principal_provider=lambda: calls.append(1) or "S",
                    principal=True)
            with self.assertRaises(RuntimeError):
                mc._base_url()
            with self.assertRaises(RuntimeError):
                mc.daemon_identity()
        self.assertEqual(calls, [])

    def test_custom_https_origin_used_everywhere(self):
        with self._env(MAILBOX_BASE_URL="https://mailbox.rizeva.my.id/"):
            url, _ = mc.mcp_endpoint(secret_provider=lambda: "ADMINPATH",
                                     principal=False)
            self.assertEqual(
                url, "https://mailbox.rizeva.my.id/ADMINPATH/mcp")
            self.assertEqual(mc._base_url(),
                             "https://mailbox.rizeva.my.id")
            self.assertEqual(mc.daemon_identity()["origin"],
                             "https://mailbox.rizeva.my.id")
            with tempfile.TemporaryDirectory() as td:
                async def provider():
                    return "FAKESECRET"
                sub = mc.SseWakeSubscriber(provider, td)
                self.assertEqual(sub._base_url,
                                 "https://mailbox.rizeva.my.id")

    def test_loopback_http_needs_explicit_optin(self):
        for base in ("http://127.0.0.1:8765", "http://localhost:8765",
                     "http://[::1]:8765"):
            with self._env(MAILBOX_BASE_URL=base):
                with self.assertRaises(RuntimeError, msg=base):
                    mc._base_url()
            with self._env(MAILBOX_BASE_URL=base,
                           MAILBOX_ALLOW_INSECURE_LOOPBACK="1"):
                self.assertEqual(mc._base_url(), base)
        # Opt-in never widens to non-loopback cleartext.
        with self._env(MAILBOX_BASE_URL="http://mailbox.example",
                       MAILBOX_ALLOW_INSECURE_LOOPBACK="1"):
            with self.assertRaises(RuntimeError):
                mc._base_url()

    def test_userinfo_query_fragment_scheme_rejected(self):
        for base in ("https://user:pass@mailbox.example",
                     "https://mailbox.example/?x=1",
                     "https://mailbox.example/#frag",
                     "ftp://mailbox.example",
                     "mailbox.example", ""):
            with self._env(MAILBOX_BASE_URL=base):
                with self.assertRaises(RuntimeError, msg=base):
                    mc._base_url()

    def test_normalization_for_exact_origin_compare(self):
        with self._env(MAILBOX_BASE_URL="HTTPS://Mailbox.Example:443/"):
            self.assertEqual(mc._base_url(), "https://mailbox.example")

    def test_origin_mismatch_daemon_refused(self):
        with self._env(MAILBOX_BASE_URL="https://mailbox.rizeva.my.id"):
            expected = mc.daemon_identity()
        status = {"auth_mode": expected["auth_mode"],
                  "principal": expected["principal"],
                  "origin": "https://mailbox.halotec.my.id",
                  "identity_protocol": mc.IDENTITY_PROTOCOL,
                  "expected_scope": None}
        with self.assertRaises(mc.DaemonIdentityMismatch):
            mc._check_daemon_identity(status, expected=expected)
        status["origin"] = expected["origin"]
        self.assertIs(mc._check_daemon_identity(status,
                                                expected=expected),
                      status)
        # Old daemon reporting no origin never matches.
        del status["origin"]
        with self.assertRaises(mc.DaemonIdentityMismatch):
            mc._check_daemon_identity(status, expected=expected)

    def test_sanitize_redacts_secret_path_on_any_origin(self):
        # Dot PR43 P1: direct-mode errors may carry the legacy
        # secret-path URL on a nondefault origin, secret unknown.
        with self._env(MAILBOX_BASE_URL="https://mailbox.rizeva.my.id"):
            out = mc._sanitize(
                "ConnectError https://mailbox.rizeva.my.id/"
                "S3CR3TPATH/mcp failed")
            self.assertNotIn("S3CR3TPATH", out)
            self.assertIn("<redacted>", out)
        # Even with a different configured base, the /<seg>/mcp and
        # /<seg>/events shapes redact on any host.
        out = mc._sanitize(
            "GET https://other.example/ANOTHERSECRET/events/stream 401")
        self.assertNotIn("ANOTHERSECRET", out)
        out = mc._sanitize("POST http://127.0.0.1:8765/DEVSECRET/mcp")
        self.assertNotIn("DEVSECRET", out)

    def test_loopback_never_proxied(self):
        # Dot PR43 P1: every accepted loopback form is direct-only
        # for file transfer, regardless of proxy env / NO_PROXY edits.
        with mock.patch.dict(os.environ, {
                "http_proxy": "http://proxy.example:3128",
                "https_proxy": "http://proxy.example:3128",
                "no_proxy": "", "NO_PROXY": ""}):
            for host in ("127.0.0.1", "127.1.2.3", "localhost",
                         "sub.localhost", "::1"):
                self.assertIsNone(mc._proxy_for("http", host), host)
                self.assertIsNone(mc._proxy_for("https", host), host)
            self.assertIsNotNone(
                mc._proxy_for("https", "mailbox.example"))
        merged = mc._merged_no_proxy(None, None)
        for entry in ("127.0.0.1", "localhost", "::1", ".localhost"):
            self.assertIn(entry, merged.split(","))

    def test_cleartext_file_stream_ignores_proxy_env(self):
        seen = {}
        class FakeResp:
            status = 200
            def read(self, n=-1): return b"ok"
        class FakeConn:
            def __init__(self, host, port, timeout=None):
                seen["ctor"] = (host, port)
            def request(self, method, path, body=None, headers=None):
                seen["path"] = path
            def getresponse(self): return FakeResp()
            def close(self): pass
        with self._env(MAILBOX_BASE_URL="http://127.0.0.1:8765",
                       MAILBOX_ALLOW_INSECURE_LOOPBACK="1",
                       http_proxy="http://proxy.example:3128",
                       HTTP_PROXY="http://proxy.example:3128",
                       no_proxy="", NO_PROXY=""):
            with mock.patch.object(mc.http.client, "HTTPConnection",
                                   FakeConn):
                with mc._http_stream("GET", "/files/download/x",
                                     "tok") as resp:
                    self.assertEqual(resp.read(), b"ok")
        self.assertEqual(seen["ctor"], ("127.0.0.1", 8765))
        self.assertEqual(seen["path"], "/files/download/x")

    def test_loopback_mcp_session_uses_raw_direct_transport(self):
        # Dot PR43 P1: every MCP route (direct, list/count, SDK
        # daemon factory) must enforce direct-only loopback, not
        # inherit proxy env via the SDK default HTTP client.
        made = []
        class FakeRaw:
            def __init__(self, url, headers=None):
                made.append((url, headers))
            async def __aenter__(self):
                return self
            async def __aexit__(self, *exc):
                return False
        async def grab(factory, url):
            async with factory(url, headers={"Authorization": "x"}) as s:
                return s
        with mock.patch.object(mc, "RawMcpSession", FakeRaw):
            for url in ("http://127.0.0.1:8765/SECRET/mcp",
                        "http://localhost:8765/mcp",
                        "http://sub.localhost:8765/mcp",
                        "http://[::1]:8765/mcp",
                        "https://127.0.0.1:8765/mcp"):
                sess = asyncio.run(grab(mc._mcp_session, url))
                self.assertIsInstance(sess, FakeRaw, url)
                sess = asyncio.run(
                    grab(mc._default_session_factory, url))
                self.assertIsInstance(sess, FakeRaw, url)
        self.assertEqual(len(made), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
