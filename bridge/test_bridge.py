#!/usr/bin/env python3
"""Unit/integration tests for bridge.py with a fake mailbox backend.

Run: python3 -m unittest test_bridge -v   (stdlib only)
"""
import http.client
import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

import bridge as bridge_mod

TOKEN = "test-operator-token-0123456789abcdef"
ORIGIN = "https://space.example.test"


class FakeBackend:
    def __init__(self):
        self.inbox = [
            {"id": "aaa11111", "sender": "dot", "recipient": "muse",
             "subject": "Review", "body": "dot says hi",
             "created_at": "2026-12-24T10:00:00+00:00", "read": False},
            {"id": "bbb22222", "sender": "gemini", "recipient": "muse",
             "subject": "Re", "body": "gemini says hi",
             "created_at": "2026-12-24T10:01:00+00:00", "read": True},
        ]
        self.posted = []
        self.ack_calls = []
        self.list_calls = 0
        self.post_calls = 0
        self.post_delay = 0.0
        self.ack_delay = 0.0
        self.post_exc = None
        self.ack_exc = None
        self._seq = 0
        self._lock = threading.Lock()

    def list_inbox(self, recipient, unread_only, sender=None):
        assert recipient == "muse"
        self.list_calls += 1
        return [dict(m) for m in self.inbox
                if (not unread_only or not m["read"])
                and (sender is None or m["sender"] == sender)]

    def post(self, sender, recipient, subject, body):
        with self._lock:
            self.post_calls += 1
        if self.post_delay:
            time.sleep(self.post_delay)
        if self.post_exc:
            raise self.post_exc
        with self._lock:
            self._seq += 1
            seq = self._seq
        msg_id = f"sent{seq:04d}"
        self.posted.append({"sender": sender, "recipient": recipient,
                            "subject": subject, "body": body})
        return {"id": msg_id, "status": "posted"}

    def ack(self, message_id):
        if self.ack_delay:
            time.sleep(self.ack_delay)
        self.ack_calls.append(message_id)
        if self.ack_exc:
            raise self.ack_exc
        for m in self.inbox:
            if m["id"] == message_id:
                m["read"] = True
                return {"id": message_id, "status": "acked"}
        return {"id": message_id, "status": "not_found"}


class BridgeHttpTest(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.audit = io.StringIO()
        self.tmp = tempfile.TemporaryDirectory()
        config = bridge_mod.Config(
            operator_token=TOKEN, cors_origins=[ORIGIN],
            journal_path=str(Path(self.tmp.name) / "journal.json"),
            rate_all_per_min=1000, rate_write_per_min=1000)
        self.bridge = bridge_mod.Bridge(config, self.backend,
                                        audit_stream=self.audit)
        self.server = bridge_mod.ThreadingHTTPServer(
            ("127.0.0.1", 0), bridge_mod.make_handler(self.bridge))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        payload = raw
        if body is not None:
            payload = json.dumps(body)
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        parsed = json.loads(data) if data else None
        return resp.status, dict(resp.getheaders()), parsed

    def auth(self, **extra):
        return {"Authorization": f"Bearer {TOKEN}", **extra}

    # -- health / auth ------------------------------------------------------
    def test_health_no_auth_minimal(self):
        status, _, body = self.req("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"ok": True, "service": "mailbox-bridge",
                                "version": "1"})

    def test_auth_required_and_wrong_token(self):
        self.assertEqual(self.req("GET", "/messages")[0], 401)
        status, _, body = self.req(
            "GET", "/messages",
            headers={"Authorization": "Bearer wrong-token-wrong-token-00"})
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_auth_via_x_operator_token(self):
        status, _, _ = self.req("GET", "/messages",
                                headers={"X-Operator-Token": TOKEN})
        self.assertEqual(status, 200)

    # -- CORS ---------------------------------------------------------------
    def test_cors_preflight_allowed_origin_only(self):
        status, headers, _ = self.req(
            "OPTIONS", "/messages",
            headers={"Origin": ORIGIN,
                     "Access-Control-Request-Method": "POST"})
        self.assertEqual(status, 204)
        self.assertEqual(headers["Access-Control-Allow-Origin"], ORIGIN)

        status, headers, _ = self.req(
            "OPTIONS", "/messages",
            headers={"Origin": "https://evil.example.test",
                     "Access-Control-Request-Method": "POST"})
        self.assertEqual(status, 403)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_cors_header_reflected_only_for_allowlist(self):
        _, headers, _ = self.req("GET", "/messages",
                                 headers=self.auth(Origin=ORIGIN))
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), ORIGIN)
        _, headers, _ = self.req(
            "GET", "/messages",
            headers=self.auth(Origin="https://evil.example.test"))
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    # -- list / channels ------------------------------------------------------
    def test_list_umum_and_channel_filter(self):
        status, _, body = self.req("GET", "/messages?channel=umum",
                                   headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in body["messages"]],
                         ["aaa11111", "bbb22222"])
        self.assertTrue(all(m["direction"] == "in"
                            for m in body["messages"]))

        _, _, body = self.req("GET", "/messages?channel=dot",
                              headers=self.auth())
        self.assertEqual([m["id"] for m in body["messages"]], ["aaa11111"])

        _, _, body = self.req("GET", "/messages?channel=umum&unread=1",
                              headers=self.auth())
        self.assertEqual([m["id"] for m in body["messages"]], ["aaa11111"])

    def test_list_invalid_params(self):
        for path in ("/messages?channel=nope", "/messages?unread=maybe",
                     "/messages?limit=0", "/messages?limit=999"):
            self.assertEqual(
                self.req("GET", path, headers=self.auth())[0], 400, path)

    # -- post -----------------------------------------------------------------
    def test_post_forces_sender_and_journals_outgoing(self):
        status, _, body = self.req(
            "POST", "/messages",
            body={"recipient": "mia", "body": "halo mia"},
            headers=self.auth())
        self.assertEqual(status, 201)
        self.assertEqual(self.backend.posted[0]["sender"], "muse")
        self.assertTrue(self.backend.posted[0]["subject"].startswith("[GRUP]"))

        _, _, listing = self.req("GET", "/messages?channel=mia",
                                 headers=self.auth())
        self.assertEqual(len(listing["messages"]), 1)
        self.assertEqual(listing["messages"][0]["direction"], "out")
        self.assertEqual(listing["messages"][0]["body"], "halo mia")

        journal = Path(self.tmp.name) / "journal.json"
        self.assertEqual(stat.S_IMODE(journal.stat().st_mode), 0o600)

    def test_post_recipient_allowlist_and_sender_spoof(self):
        status, _, body = self.req(
            "POST", "/messages",
            body={"recipient": "stranger", "body": "hi"},
            headers=self.auth())
        self.assertEqual((status, body["error"]),
                         (400, "recipient_not_allowed"))

        status, _, body = self.req(
            "POST", "/messages",
            body={"recipient": "dot", "body": "hi", "sender": "rizky"},
            headers=self.auth())
        self.assertEqual((status, body["error"]), (403, "sender_forbidden"))
        self.assertEqual(self.backend.posted, [])

    def test_post_validation(self):
        cases = [
            ({"recipient": "dot"}, "invalid_body"),
            ({"recipient": "dot", "body": "   "}, "invalid_body"),
            ({"recipient": "dot", "body": "x" * 8001}, "invalid_body"),
            ({"recipient": "dot", "body": "hi", "subject": "s" * 201},
             "invalid_subject"),
            ({"recipient": "dot", "body": "hi", "extra": 1},
             "unknown_fields"),
        ]
        for payload, code in cases:
            status, _, body = self.req("POST", "/messages", body=payload,
                                       headers=self.auth())
            self.assertEqual((status, body["error"]), (400, code), payload)

        status, _, body = self.req(
            "POST", "/messages", raw="{not json",
            headers=self.auth(**{"Content-Type": "application/json"}))
        self.assertEqual((status, body["error"]), (400, "invalid_json"))

        status, _, body = self.req(
            "POST", "/messages", raw="hello",
            headers=self.auth(**{"Content-Type": "text/plain"}))
        self.assertEqual(status, 415)

    def test_post_idempotency_key_dedupes(self):
        headers = self.auth(**{"Idempotency-Key": "space-send-1"})
        first = self.req("POST", "/messages",
                         body={"recipient": "dot", "body": "sekali saja"},
                         headers=headers)
        second = self.req("POST", "/messages",
                          body={"recipient": "dot", "body": "sekali saja"},
                          headers=headers)
        self.assertEqual(first[0], 201)
        self.assertEqual(second[0], 200)
        self.assertTrue(second[2]["duplicate"])
        self.assertEqual(first[2]["id"], second[2]["id"])
        self.assertEqual(len(self.backend.posted), 1)

    # -- ack --------------------------------------------------------------------
    def test_ack_idempotent_backend_called_once(self):
        first = self.req("POST", "/messages/aaa11111/ack", raw="",
                         headers=self.auth())
        second = self.req("POST", "/messages/aaa11111/ack", raw="",
                          headers=self.auth())
        self.assertEqual(first[0], 200)
        self.assertFalse(first[2]["already"])
        self.assertEqual(second[0], 200)
        self.assertTrue(second[2]["already"])
        self.assertEqual(self.backend.ack_calls, ["aaa11111"])

    def test_ack_not_found_and_bad_id(self):
        status, _, body = self.req("POST", "/messages/zzz99999/ack", raw="",
                                   headers=self.auth())
        self.assertEqual((status, body["error"]), (404, "message_not_found"))
        status, _, body = self.req("POST", "/messages/bad%20id/ack", raw="",
                                   headers=self.auth())
        self.assertEqual((status, body["error"]),
                         (400, "invalid_message_id"))

    # -- misc -------------------------------------------------------------------
    def test_inbox_cache_ttl_and_invalidation_on_ack(self):
        self.req("GET", "/messages?channel=umum", headers=self.auth())
        self.req("GET", "/messages?channel=dot", headers=self.auth())
        # per-channel sender page: umum and dot are separate fetches
        self.assertEqual(self.backend.list_calls, 2)
        self.req("GET", "/messages?channel=dot", headers=self.auth())
        self.assertEqual(self.backend.list_calls, 2)  # dot hit cached
        self.req("POST", "/messages/aaa11111/ack", raw="",
                 headers=self.auth())
        self.req("GET", "/messages?channel=umum", headers=self.auth())
        self.assertEqual(self.backend.list_calls, 3)  # ack invalidated

    def test_unknown_route_and_method(self):
        self.assertEqual(self.req("GET", "/nope", headers=self.auth())[0], 404)
        self.assertEqual(
            self.req("DELETE", "/messages", headers=self.auth())[0], 405)

    def test_audit_log_has_no_body_subject_or_token(self):
        self.req("POST", "/messages",
                 body={"recipient": "dot", "subject": "RAHASIA-SUBJEK",
                       "body": "RAHASIA-BODY"},
                 headers=self.auth())
        self.req("GET", "/messages?channel=dot", headers=self.auth())
        log = self.audit.getvalue()
        self.assertIn('"route": "/messages"', log)
        self.assertNotIn("RAHASIA", log)
        self.assertNotIn(TOKEN, log)


class IdempotencyRaceTest(BridgeHttpTest):
    def test_concurrent_post_same_key_sends_once(self):
        self.backend.post_delay = 0.3
        headers = self.auth(**{"Idempotency-Key": "race-1"})
        results = []
        def send():
            results.append(self.req(
                "POST", "/messages",
                body={"recipient": "dot", "body": "race"},
                headers=headers))
        threads = [threading.Thread(target=send) for _ in range(2)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(sorted(r[0] for r in results), [200, 201])
        self.assertEqual(results[0][2]["id"], results[1][2]["id"])
        self.assertEqual(self.backend.post_calls, 1)
        self.assertEqual(len(self.backend.posted), 1)

    def test_same_key_changed_recipient_or_body_conflict_409(self):
        headers = self.auth(**{"Idempotency-Key": "reuse-1"})
        first = self.req("POST", "/messages",
                         body={"recipient": "dot", "body": "untuk dot"},
                         headers=headers)
        self.assertEqual(first[0], 201)
        for payload in ({"recipient": "mia", "body": "untuk dot"},
                        {"recipient": "dot", "body": "body lain"}):
            status, _, body = self.req("POST", "/messages", body=payload,
                                       headers=headers)
            self.assertEqual((status, body["error"]),
                             (409, "idempotency_conflict"))
        self.assertEqual(self.backend.post_calls, 1)

    def test_upstream_ambiguous_post_never_redispatches(self):
        self.backend.post_exc = TimeoutError("simulated after commit")
        headers = self.auth(**{"Idempotency-Key": "amb-1"})
        payload = {"recipient": "dot", "body": "mungkin terkirim"}
        status, _, body = self.req("POST", "/messages", body=payload,
                                   headers=headers)
        self.assertEqual((status, body["error"]), (502, "upstream_unknown"))
        self.backend.post_exc = None
        status, _, body = self.req("POST", "/messages", body=payload,
                                   headers=headers)
        self.assertEqual((status, body["error"]),
                         (409, "idempotency_unknown"))
        self.assertEqual(self.backend.post_calls, 1)

    def test_unknown_reservation_survives_restart(self):
        self.backend.post_exc = TimeoutError("boom")
        headers = self.auth(**{"Idempotency-Key": "amb-restart"})
        payload = {"recipient": "dot", "body": "restart unknown"}
        self.assertEqual(self.req("POST", "/messages", body=payload,
                                  headers=headers)[0], 502)
        # Simulate restart: fresh Bridge over the same journal file.
        config = bridge_mod.Config(
            operator_token=TOKEN,
            journal_path=str(Path(self.tmp.name) / "journal.json"))
        backend2 = FakeBackend()
        bridge2 = bridge_mod.Bridge(config, backend2,
                                    audit_stream=io.StringIO())
        with self.assertRaises(bridge_mod.IdempotencyConflict) as ctx:
            bridge2.post_message("dot", "[GRUP] restart unknown",
                                 "restart unknown", "amb-restart")
        self.assertEqual(ctx.exception.code, "idempotency_unknown")
        self.assertEqual(backend2.post_calls, 0)

    def test_failed_reservation_persist_sends_nothing(self):
        self.bridge.journal._save_locked = lambda: "failed"
        status, _, body = self.req(
            "POST", "/messages", body={"recipient": "dot", "body": "x"},
            headers=self.auth(**{"Idempotency-Key": "no-persist"}))
        self.assertEqual((status, body["error"]),
                         (503, "journal_unavailable"))
        self.assertEqual(self.backend.post_calls, 0)

    def test_concurrent_ack_calls_upstream_once(self):
        self.backend.ack_delay = 0.3
        results = []
        def ack():
            results.append(self.req("POST", "/messages/aaa11111/ack",
                                    raw="", headers=self.auth()))
        threads = [threading.Thread(target=ack) for _ in range(2)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual([r[0] for r in results], [200, 200])
        self.assertEqual(sorted(r[2]["already"] for r in results),
                         [False, True])
        self.assertEqual(self.backend.ack_calls, ["aaa11111"])

    def test_ack_ambiguous_then_retry_409_no_second_upstream(self):
        self.backend.ack_exc = TimeoutError("boom")
        status, _, body = self.req("POST", "/messages/aaa11111/ack",
                                   raw="", headers=self.auth())
        self.assertEqual((status, body["error"]), (502, "ack_unknown"))
        self.backend.ack_exc = None
        status, _, body = self.req("POST", "/messages/aaa11111/ack",
                                   raw="", headers=self.auth())
        self.assertEqual((status, body["error"]), (409, "ack_unknown"))
        self.assertEqual(self.backend.ack_calls, ["aaa11111"])

    def test_ack_only_muse_inbox_messages(self):
        status, _, body = self.req("POST", "/messages/zzz99999/ack",
                                   raw="", headers=self.auth())
        self.assertEqual(status, 404)
        # ownership enforced upstream (scoped principal); bridge does
        # not gate on newest-300 page membership (Dot R8 P2)
        self.assertEqual(self.backend.ack_calls, ["zzz99999"])

    def test_ack_oversized_body_rejected_before_mutation(self):
        status, _, body = self.req(
            "POST", "/messages/aaa11111/ack", raw="x" * 70000,
            headers=self.auth(**{"Content-Type": "application/json"}))
        self.assertEqual((status, body["error"]),
                         (413, "payload_too_large"))
        self.assertEqual(self.backend.ack_calls, [])

    def test_audit_route_template_and_actual_status(self):
        self.req("GET", "/secret-token-in-path-xyz", headers=self.auth())
        self.req("POST", "/messages", raw="hello",
                 headers=self.auth(**{"Content-Type": "text/plain"}))
        log = self.audit.getvalue()
        self.assertNotIn("secret-token-in-path-xyz", log)
        self.assertIn('"/<unmatched>"', log)
        self.assertIn('"status": 415', log)


class JournalSecurityTest(unittest.TestCase):
    def _journal(self, tmp):
        return bridge_mod.Journal(Path(tmp) / "journal.json")

    def test_tmp_file_mode_600_from_creation_under_umask_022(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            journal = self._journal(tmp)
            seen = {}
            real_replace = os.replace
            def spy_replace(src, dst):
                seen["mode"] = stat.S_IMODE(os.lstat(src).st_mode)
                return real_replace(src, dst)
            old_umask = os.umask(0o022)
            try:
                with mock.patch.object(bridge_mod.os, "replace", spy_replace):
                    journal.reserve_post("k" * 64, "f" * 64, "dot")
            finally:
                os.umask(old_umask)
            self.assertEqual(seen["mode"], 0o600)
            final = Path(tmp) / "journal.json"
            self.assertEqual(stat.S_IMODE(final.stat().st_mode), 0o600)

    def test_interrupted_write_cleans_tmp_and_keeps_old(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            journal = self._journal(tmp)
            journal.reserve_post("a" * 64, "f" * 64, "dot")
            before = (Path(tmp) / "journal.json").read_text()
            with mock.patch.object(bridge_mod.os, "replace",
                                   side_effect=OSError("crash")):
                with self.assertRaises(bridge_mod.JournalError):
                    journal.reserve_post("b" * 64, "f" * 64, "dot")
            self.assertEqual((Path(tmp) / "journal.json").read_text(),
                             before)
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_corrupt_journal_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            path = Path(tmp) / "journal.json"
            path.write_text("{corrupt")
            os.chmod(path, 0o600)
            with self.assertRaises(SystemExit):
                bridge_mod.Journal(path)

    def test_symlink_and_world_readable_journal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            target = Path(tmp) / "target.json"
            target.write_text("{}")
            os.chmod(target, 0o600)
            link = Path(tmp) / "journal.json"
            link.symlink_to(target)
            with self.assertRaises(SystemExit):
                bridge_mod.Journal(link)
            link.unlink()
            link.write_text("{}")
            os.chmod(link, 0o644)
            with self.assertRaises(SystemExit):
                bridge_mod.Journal(link)

    def test_non_private_journal_directory_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            with self.assertRaises(SystemExit):
                bridge_mod.Journal(Path(tmp) / "journal.json")

    def test_pending_becomes_unknown_on_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            journal = self._journal(tmp)
            journal.reserve_post("c" * 64, "f" * 64, "dot")
            journal.reserve_ack("aaa11111")
            restarted = self._journal(tmp)
            self.assertEqual(
                restarted.reservations["c" * 64]["state"], "unknown")
            self.assertEqual(
                restarted.ack_states["aaa11111"]["state"], "unknown")


class CacheGenerationTest(unittest.TestCase):
    def test_slow_read_crossing_invalidation_not_cached(self):
        backend = FakeBackend()
        started = threading.Event()
        release = threading.Event()
        real_list = backend.list_inbox
        def slow_list(recipient, unread_only, sender=None):
            started.set()
            release.wait(5)
            return real_list(recipient, unread_only, sender=sender)
        backend.list_inbox = slow_list
        config = bridge_mod.Config(operator_token=TOKEN,
                                   cache_ttl_seconds=60)
        bridge = bridge_mod.Bridge(config, backend,
                                   audit_stream=io.StringIO())
        thread = threading.Thread(
            target=lambda: bridge.list_messages("umum", False, 10))
        thread.start()
        self.assertTrue(started.wait(5))
        bridge._invalidate_cache()  # e.g. ACK landed mid-read
        release.set()
        thread.join(5)
        backend.list_inbox = real_list
        bridge.list_messages("umum", False, 10)
        self.assertEqual(backend.list_calls, 2)  # stale snapshot not cached


class SolR2FixTest(BridgeHttpTest):
    def test_secret_log_redaction_filter(self):
        import logging
        filt = bridge_mod._SecretRedactFilter("SECRETXYZ123456")
        record = logging.LogRecord(
            "mcp", logging.ERROR, "x", 1,
            "failed https://mailbox.example/SECRETXYZ123456/mcp %s",
            ("https://h/othersecret/mcp",), None)
        self.assertTrue(filt.filter(record))
        self.assertNotIn("SECRETXYZ123456", record.msg)
        self.assertNotIn("othersecret", record.args[0])
        self.assertIn("REDACTED", record.msg)

    def test_empty_journal_path_refused(self):
        with self.assertRaises(SystemExit):
            bridge_mod.Config(operator_token=TOKEN, journal_path="")
        with mock.patch.dict(os.environ,
                             {"MAILBOX_BRIDGE_OPERATOR_TOKEN": TOKEN,
                              "MAILBOX_BRIDGE_JOURNAL": "  "}):
            with self.assertRaises(SystemExit):
                bridge_mod.Config.from_env()

    def test_eviction_restored_when_reservation_persist_fails(self):
        journal = self.bridge.journal
        entry = {"id": "oldest01", "direction": "out", "sender": "muse",
                 "recipient": "dot", "subject": "s", "body": "b",
                 "created_at": "2026-01-01T00:00:00+00:00", "read": True}
        journal.sent = [entry]
        fingerprint = bridge_mod._post_fingerprint("dot", "s", "b")
        journal.reservations = {
            "oldest-key": {"fingerprint": fingerprint, "state": "done",
                           "recipient": "dot", "entry_id": "oldest01",
                           "created_at": "2026-01-01T00:00:00+00:00"}}
        for i in range(bridge_mod.MAX_IDEMPOTENCY_RECORDS - 1):
            journal.reservations[f"k{i}"] = {
                "fingerprint": "f" * 64, "state": "done",
                "recipient": "dot", "entry_id": f"gone{i}",
                "created_at": "2026-06-01T00:00:00+00:00"}
        journal._save_locked = lambda: "failed"
        with self.assertRaises(bridge_mod.JournalError):
            journal.reserve_post("new-key", "f" * 64, "dot")
        self.assertIn("oldest-key", journal.reservations)
        self.assertNotIn("new-key", journal.reservations)
        journal._save_locked = lambda: "ok"
        state, found = journal.reserve_post("oldest-key", fingerprint,
                                            "dot")
        self.assertEqual(state, "done")
        self.assertEqual(found["id"], "oldest01")

    def test_ack_membership_miss_refreshes_cache(self):
        # Populate full-inbox cache without the new message.
        self.req("GET", "/messages?channel=umum", headers=self.auth())
        self.backend.inbox.append(
            {"id": "newmsg01", "sender": "mia", "recipient": "muse",
             "subject": "baru", "body": "halo",
             "created_at": "2026-12-24T11:00:00+00:00", "read": False})
        status, _, body = self.req("POST", "/messages/newmsg01/ack",
                                   raw="", headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(self.backend.ack_calls, ["newmsg01"])

    def test_ack_receipt_persist_failure_invalidates_cache(self):
        self.req("GET", "/messages?channel=umum", headers=self.auth())
        calls_before = self.backend.list_calls
        saves = iter(["ok", "failed"])  # reserve ok, complete fails
        self.bridge.journal._save_locked = lambda: next(saves)
        status, _, body = self.req("POST", "/messages/aaa11111/ack",
                                   raw="", headers=self.auth())
        self.assertEqual((status, body["error"]),
                         (503, "journal_persist_failed"))
        self.bridge.journal._save_locked = lambda: "ok"
        self.req("GET", "/messages?channel=umum", headers=self.auth())
        self.assertGreater(self.backend.list_calls, calls_before)


class SolR3FixTest(BridgeHttpTest):
    def test_log_filter_redacts_traceback_via_formatter(self):
        import logging
        filt = bridge_mod._SecretRedactFilter("SECRETXYZ123456")
        try:
            raise RuntimeError(
                "503 https://mailbox.example/SECRETXYZ123456/mcp")
        except RuntimeError:
            import sys as _sys
            record = logging.LogRecord(
                "mcp.client", logging.ERROR, "x", 1, "init failed",
                (), _sys.exc_info())
        self.assertTrue(filt.filter(record))
        rendered = logging.Formatter("%(message)s").format(record)
        self.assertNotIn("SECRETXYZ123456", rendered)
        self.assertIn("REDACTED", rendered)

    def test_install_redaction_covers_child_logger_output(self):
        import logging
        root = logging.getLogger()
        saved_handlers = root.handlers[:]
        saved_filters = root.filters[:]
        stream = io.StringIO()
        try:
            root.handlers = []
            bridge_mod._install_secret_log_redaction("SECRETXYZ123456")
            # Point the installed root handler at our capture stream.
            for handler in root.handlers:
                handler.setStream(stream)
            child = logging.getLogger("mcp.client.streamable_http")
            try:
                raise RuntimeError(
                    "503 https://mailbox.example/SECRETXYZ123456/mcp")
            except RuntimeError:
                child.error("init failed", exc_info=True)
            out = stream.getvalue()
            self.assertIn("init failed", out)
            self.assertNotIn("SECRETXYZ123456", out)
        finally:
            root.handlers = saved_handlers
            root.filters = saved_filters

    def test_keepalive_sequence_201_415_health(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST", "/messages",
                         body=json.dumps({"recipient": "dot", "body": "hi"}),
                         headers=self.auth(
                             **{"Content-Type": "application/json"}))
            resp = conn.getresponse(); resp.read()
            self.assertEqual(resp.status, 201)
            conn.request("POST", "/messages", body="hello",
                         headers=self.auth(
                             **{"Content-Type": "text/plain"}))
            resp = conn.getresponse(); resp.read()
            self.assertEqual(resp.status, 415)
            self.assertEqual(resp.getheader("Connection"), "close")
            # Server closes after unread-body error; client must get a
            # clean new response, never a 501 from body-as-request-line.
            try:
                conn.request("GET", "/health")
                resp = conn.getresponse(); resp.read()
                status = resp.status
            except (http.client.RemoteDisconnected, ConnectionResetError):
                conn.close()
                conn = http.client.HTTPConnection(
                    "127.0.0.1", self.port, timeout=5)
                conn.request("GET", "/health")
                resp = conn.getresponse(); resp.read()
                status = resp.status
            self.assertEqual(status, 200)
        finally:
            conn.close()


class JournalUncertainCommitTest(unittest.TestCase):
    def test_dir_fsync_failure_after_rename_memory_disk_consistent(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            journal = bridge_mod.Journal(Path(tmp) / "journal.json")
            journal.reservations = {
                "oldest-key": {"fingerprint": "f" * 64, "state": "done",
                               "recipient": "dot", "entry_id": "gone",
                               "created_at": "2026-01-01T00:00:00+00:00"}}
            for i in range(bridge_mod.MAX_IDEMPOTENCY_RECORDS - 1):
                journal.reservations[f"k{i}"] = {
                    "fingerprint": "f" * 64, "state": "done",
                    "recipient": "dot", "entry_id": f"gone{i}",
                    "created_at": "2026-06-01T00:00:00+00:00"}
            self.assertEqual(journal._save_locked(), "ok")
            real_fsync = os.fsync
            calls = {"n": 0}
            def flaky_fsync(fd):
                calls["n"] += 1
                if calls["n"] == 2:  # directory fsync after rename
                    raise OSError("dir fsync failed")
                return real_fsync(fd)
            with mock.patch.object(bridge_mod.os, "fsync", flaky_fsync):
                with self.assertRaises(bridge_mod.JournalError):
                    journal.reserve_post("new-key", "f" * 64, "dot")
            restarted = bridge_mod.Journal(Path(tmp) / "journal.json")
            # Rejected reservation evicted nothing: oldest key intact in
            # memory and on disk, new key pending->unknown in both.
            self.assertEqual(set(journal.reservations),
                             set(restarted.reservations))
            self.assertIn("oldest-key", restarted.reservations)
            self.assertEqual(
                restarted.reservations["new-key"]["state"], "unknown")
            state, _ = journal.reserve_post("oldest-key", "f" * 64, "dot")
            self.assertEqual(state, "unknown")  # done but entry pruned
            self.assertIn("oldest-key", journal.reservations)


class DotR3FixTest(BridgeHttpTest):
    def test_log_filter_cleans_url_object_args(self):
        import logging
        class FakeUrl:
            def __str__(self):
                return "https://mailbox.example/SECRETXYZ123456/mcp"
        filt = bridge_mod._SecretRedactFilter("SECRETXYZ123456")
        record = logging.LogRecord(
            "httpx", logging.ERROR, "x", 1, "POST %s failed",
            (FakeUrl(),), None)
        filt.filter(record)
        rendered = logging.Formatter("%(message)s").format(record)
        self.assertNotIn("SECRETXYZ123456", rendered)
        self.assertIn("REDACTED", rendered)

    def test_ack_unknown_retention_bounded(self):
        journal = self.bridge.journal
        for i in range(bridge_mod.MAX_ACKED_RECORDS):
            journal.ack_states[f"old{i:05d}"] = {
                "state": "unknown",
                "created_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}"}
        state = journal.reserve_ack("aaa11111")
        self.assertEqual(state, "reserved")
        self.assertLessEqual(len(journal.ack_states),
                             bridge_mod.MAX_ACKED_RECORDS)
        self.assertNotIn("old00000", journal.ack_states)


class SolR4FixTest(BridgeHttpTest):
    def test_ack_reserve_persist_failure_restores_evicted_unknown(self):
        journal = self.bridge.journal
        for i in range(bridge_mod.MAX_ACKED_RECORDS):
            journal.ack_states[f"old{i:05d}"] = {
                "state": "unknown",
                "created_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}"}
        journal._save_locked = lambda: "failed"
        with self.assertRaises(bridge_mod.JournalError):
            journal.reserve_ack("aaa11111")
        self.assertIn("old00000", journal.ack_states)
        self.assertNotIn("aaa11111", journal.ack_states)
        journal._save_locked = lambda: "ok"
        self.assertEqual(journal.reserve_ack("old00000"), "unknown")


class SolR5FixTest(BridgeHttpTest):
    def test_post_cap_all_unknown_fails_closed_no_growth(self):
        journal = self.bridge.journal
        for i in range(bridge_mod.MAX_IDEMPOTENCY_RECORDS):
            journal.reservations[f"u{i}"] = {
                "fingerprint": "f" * 64, "state": "unknown",
                "recipient": "dot", "created_at": "2026-01-01T00:00:00"}
        status, _, body = self.req(
            "POST", "/messages", body={"recipient": "dot", "body": "x"},
            headers=self.auth(**{"Idempotency-Key": "one-too-many"}))
        self.assertEqual(status, 503)
        self.assertEqual(self.backend.post_calls, 0)
        self.assertEqual(len(journal.reservations),
                         bridge_mod.MAX_IDEMPOTENCY_RECORDS)

    def test_ack_uncertain_at_cap_keeps_old_unknown(self):
        journal = self.bridge.journal
        for i in range(bridge_mod.MAX_ACKED_RECORDS):
            journal.ack_states[f"old{i:05d}"] = {
                "state": "unknown",
                "created_at": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}"}
        self.assertEqual(journal._save_locked(), "ok")
        real_fsync = os.fsync
        calls = {"n": 0}
        def flaky_fsync(fd):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("dir fsync failed")
            return real_fsync(fd)
        with mock.patch.object(bridge_mod.os, "fsync", flaky_fsync):
            with self.assertRaises(bridge_mod.JournalError):
                journal.reserve_ack("aaa11111")
        self.assertIn("old00000", journal.ack_states)
        restarted = bridge_mod.Journal(
            Path(self.tmp.name) / "journal.json")
        self.assertIn("old00000", restarted.ack_states)
        self.assertEqual(restarted.ack_states["aaa11111"]["state"],
                         "unknown")
        self.assertEqual(journal.reserve_ack("old00000"), "unknown")


class PackagingTest(unittest.TestCase):
    def test_dockerfile_bridge_readable_by_unprivileged_user(self):
        dockerfile = (Path(__file__).parent / "Dockerfile").read_text()
        self.assertIn("COPY --chmod=0444 bridge.py /app/bridge.py",
                      dockerfile)
        self.assertIn("USER bridge", dockerfile)


class UpstreamPaginationTest(unittest.TestCase):
    def test_list_inbox_bounded_newest_page_reversed(self):
        backend = bridge_mod.McpMailboxBackend.__new__(
            bridge_mod.McpMailboxBackend)
        seen = {}
        def fake_call(tool, args):
            seen.update(tool=tool, args=args)
            return json.dumps([{"id": "new"}, {"id": "old"}])
        backend._call = fake_call
        out = backend.list_inbox("muse", False)
        self.assertEqual(seen["args"]["limit"], 300)
        self.assertTrue(seen["args"]["newest_first"])
        self.assertEqual([m["id"] for m in out], ["old", "new"])


class ChannelFilterAckOldTest(BridgeHttpTest):
    def test_channel_fetch_uses_sender_filter(self):
        seen = []
        orig = self.backend.list_inbox
        def spy(recipient, unread_only, sender=None):
            seen.append(sender)
            return orig(recipient, unread_only, sender=sender)
        self.backend.list_inbox = spy
        msgs = self.bridge.list_messages("gemini", False, 50)
        self.assertEqual(seen, ["gemini"])
        self.assertEqual([m["id"] for m in msgs], ["bbb22222"])

    def test_ack_old_message_not_in_page_still_acks(self):
        # Message exists upstream but is not in any cached page; ack
        # must rely on upstream scope, not local membership.
        self.backend.inbox.append(
            {"id": "old99999", "sender": "dot", "recipient": "muse",
             "subject": "old", "body": "x",
             "created_at": "2026-01-01T00:00:00+00:00", "read": False})
        status, already = self.bridge.ack_message("old99999")
        self.assertEqual((status, already), ("acked", False))
        status, _ = self.bridge.ack_message("missing1")
        self.assertEqual(status, "not_found")


class RateLimitTest(unittest.TestCase):
    def test_write_rate_limit_429(self):
        backend = FakeBackend()
        config = bridge_mod.Config(operator_token=TOKEN,
                                   rate_all_per_min=1000,
                                   rate_write_per_min=2)
        bridge = bridge_mod.Bridge(config, backend, audit_stream=io.StringIO())
        server = bridge_mod.ThreadingHTTPServer(
            ("127.0.0.1", 0), bridge_mod.make_handler(bridge))
        server.daemon_threads = True
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            statuses = []
            for i in range(3):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST", "/messages",
                    body=json.dumps({"recipient": "dot", "body": f"m{i}"}),
                    headers={"Authorization": f"Bearer {TOKEN}",
                             "Content-Type": "application/json"})
                resp = conn.getresponse()
                resp.read()
                statuses.append(resp.status)
                if resp.status == 429:
                    self.assertIn("Retry-After", dict(resp.getheaders()))
                conn.close()
            self.assertEqual(statuses, [201, 201, 429])
        finally:
            server.shutdown()
            server.server_close()


class ConfigTest(unittest.TestCase):
    def test_short_operator_token_refused(self):
        with self.assertRaises(SystemExit):
            bridge_mod.Config(operator_token="short")

    def test_invalid_cors_origins_refused(self):
        for origin in ("*", "null", "https://x.example/path",
                       "http://evil.example", "https://*.example",
                       "ftp://x.example"):
            with self.assertRaises(SystemExit, msg=origin):
                bridge_mod.Config(operator_token=TOKEN,
                                  cors_origins=[origin])
        cfg = bridge_mod.Config(
            operator_token=TOKEN,
            cors_origins=["https://space.example.test/",
                          "http://127.0.0.1:8790"])
        self.assertEqual(cfg.cors_origins,
                         frozenset({"https://space.example.test",
                                    "http://127.0.0.1:8790"}))

    def test_secret_file_mode_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secret"
            path.write_text("x" * 32)
            os.chmod(path, 0o644)
            with self.assertRaises(SystemExit):
                bridge_mod._read_secret_file(str(path), "test secret")
            os.chmod(path, 0o600)
            self.assertEqual(
                bridge_mod._read_secret_file(str(path), "test secret"),
                "x" * 32)



class BridgeIdentityTest(unittest.TestCase):
    """Issue #14: startup must prove the upstream credential is the
    scoped muse principal (server whoami, issue #12), fail closed."""

    def _backend(self, payload=None, exc=None):
        backend = bridge_mod.McpMailboxBackend.__new__(
            bridge_mod.McpMailboxBackend)
        seen = []
        def fake_call(tool, args):
            seen.append((tool, args))
            if exc is not None:
                raise exc
            return payload if isinstance(payload, str) else json.dumps(payload)
        backend._call = fake_call
        return backend, seen

    def test_scoped_muse_identity_accepted(self):
        backend, seen = self._backend(
            {"principal": "muse", "auth_mode": "principal",
             "send_to": ["dot"], "act_as": []})
        backend.verify_identity()  # must not raise
        self.assertEqual(seen, [("whoami", {})])

    def test_wildcard_or_out_of_scope_send_to_refused(self):
        # Luna final P2: send_to presence alone is not scope proof.
        for send_to in (["*"], ["dot", "*"], ["evil"], ["dot", "evil"],
                        [], [""], ["  "], [7], ["dot", "DOT"],
                        "dot", None):
            backend, _ = self._backend(
                {"principal": "muse", "auth_mode": "principal",
                 "send_to": send_to, "act_as": []})
            with self.assertRaises(SystemExit, msg=repr(send_to)):
                backend.verify_identity()

    def test_known_scope_variants_accepted(self):
        for send_to in (["dot", "gemini", "mia-mia", "muse-anak"],
                        [" MIA "], ["rizky", "nay"]):
            backend, _ = self._backend(
                {"principal": "muse", "auth_mode": "principal",
                 "send_to": send_to, "act_as": []})
            backend.verify_identity()  # must not raise

    def test_act_as_delegation_refused(self):
        for act_as in (["dot"], ["muse"], None, "dot"):
            backend, _ = self._backend(
                {"principal": "muse", "auth_mode": "principal",
                 "send_to": ["dot"], "act_as": act_as})
            with self.assertRaises(SystemExit, msg=repr(act_as)):
                backend.verify_identity()

    def test_admin_identity_refused(self):
        backend, _ = self._backend(
            {"principal": None, "auth_mode": "admin",
             "send_to": None, "act_as": None})
        with self.assertRaises(SystemExit):
            backend.verify_identity()

    def test_foreign_principal_refused(self):
        for principal in ("dot", "rizky", "", None, 7):
            backend, _ = self._backend(
                {"principal": principal, "auth_mode": "principal",
                 "send_to": ["dot"], "act_as": []})
            with self.assertRaises(SystemExit, msg=repr(principal)):
                backend.verify_identity()

    def test_malformed_assertion_refused(self):
        for payload in ("not json", "[]", "{}", json.dumps(
                {"principal": "muse", "auth_mode": "principal"})):
            backend, _ = self._backend(payload)
            with self.assertRaises(SystemExit, msg=payload):
                backend.verify_identity()

    def test_unverifiable_upstream_refused_without_leak(self):
        backend, _ = self._backend(exc=RuntimeError("boom /secretpath/mcp"))
        with self.assertRaises(SystemExit) as ctx:
            backend.verify_identity()
        self.assertNotIn("secretpath", str(ctx.exception))

    def test_main_verifies_identity_before_serving(self):
        calls = []
        class FakeBackend:
            def verify_identity(self):
                calls.append("verify")
                raise SystemExit("refused")
        orig = (bridge_mod.Config, bridge_mod.McpMailboxBackend,
                bridge_mod.serve)
        bridge_mod.Config = type("C", (), {
            "from_env": staticmethod(lambda: object())})
        bridge_mod.McpMailboxBackend = FakeBackend
        bridge_mod.serve = lambda *a: calls.append("serve")
        try:
            with self.assertRaises(SystemExit):
                bridge_mod.main()
        finally:
            (bridge_mod.Config, bridge_mod.McpMailboxBackend,
             bridge_mod.serve) = orig
        self.assertEqual(calls, ["verify"])


if __name__ == "__main__":
    unittest.main()
