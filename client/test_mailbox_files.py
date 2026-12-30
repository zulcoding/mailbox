"""CLI send-file/get-file: streaming helpers, token never printed,
overwrite refusal, sha256 verify. No network (fakes injected)."""
import contextlib, hashlib, os, importlib.util, io, json, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location(
    "mailbox_cli_files", Path(__file__).parent / "mailbox_cli.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

class FileCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mbcli-"))
        self.data = b"file-bytes-" * 10000
        self.src = self.tmp / "in.zip"
        self.src.write_bytes(self.data)
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.calls = []
        self._orig_call, self._orig_http = cli._run_call, cli._http_stream

    def tearDown(self):
        cli._run_call, cli._http_stream = self._orig_call, self._orig_http

    def test_send_file_streams_and_hides_token(self):
        def fake_call(tool, args, direct):
            self.calls.append((tool, args))
            if tool == "create_file_upload":
                assert args["sender"] == "muse"  # admin transport needs it
                assert args["size"] == len(self.data)
                assert args["sha256"] == self.sha
                return json.dumps({"status": "pending", "file_id": "f" * 32,
                                   "upload_path": "/files/upload/" + "f" * 32,
                                   "upload_token": "SECRET-TOKEN",
                                   "filename": "in.zip"})
            assert args["attachment_ids"] == ["f" * 32]
            return json.dumps({"id": "msg1", "status": "posted",
                               "thread_id": "msg1"})
        sent = {}
        def fake_http(method, path, token, body_file=None, size=None):
            sent.update(method=method, token=token, size=size,
                        data=body_file.read())
            return contextlib.closing(io.BytesIO(json.dumps(
                {"status": "ready", "sha256": self.sha}).encode()))
        cli._run_call, cli._http_stream = fake_call, fake_http
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.send_file(SimpleNamespace(
                path=str(self.src), recipient="dot", sender="muse",
                subject="s", body=None, body_file=None, filename=""), True)
        self.assertEqual(rc, 0)
        self.assertEqual(sent["data"], self.data)
        self.assertEqual(sent["method"], "PUT")
        self.assertNotIn("SECRET-TOKEN", out.getvalue())

    def test_get_file_verify_and_overwrite_refusal(self):
        def fake_call(tool, args, direct):
            return json.dumps({"status": "ready",
                               "download_path": "/files/download/x",
                               "download_token": "SECRET-TOKEN",
                               "size": len(self.data), "sha256": self.sha})
        cli._run_call = fake_call
        cli._http_stream = lambda *a, **k: contextlib.closing(
            io.BytesIO(self.data))
        out_path = self.tmp / "out.zip"
        args = SimpleNamespace(file_id="f" * 32, out=str(out_path),
                               force=False)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.get_file(args, True), 0)
        self.assertEqual(out_path.read_bytes(), self.data)
        self.assertNotIn("SECRET-TOKEN", buf.getvalue())
        with self.assertRaises(RuntimeError):
            cli.get_file(args, True)  # exists, no --force

    def test_get_file_sha_mismatch_discards(self):
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": 3, "sha256": "0" * 64})
        cli._http_stream = lambda *a, **k: contextlib.closing(
            io.BytesIO(b"abc"))
        out_path = self.tmp / "bad.zip"
        with self.assertRaises(RuntimeError):
            cli.get_file(SimpleNamespace(
                file_id="f" * 32, out=str(out_path), force=False), True)
        self.assertFalse(out_path.exists())
        self.assertEqual(list(self.tmp.glob("*.part")), [])

    def test_get_file_oversize_stream_discards(self):
        # Declared size 3 but stream sends more: hard cap while
        # streaming, temp discarded, no output file.
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": 3,
             "sha256": hashlib.sha256(b"abc").hexdigest()})
        cli._http_stream = lambda *a, **k: contextlib.closing(
            io.BytesIO(b"abc" + b"x" * 100000))
        out_path = self.tmp / "over.zip"
        with self.assertRaises(RuntimeError):
            cli.get_file(SimpleNamespace(
                file_id="f" * 32, out=str(out_path), force=False), True)
        self.assertFalse(out_path.exists())
        self.assertEqual(list(self.tmp.glob("*.part")), [])

    def test_get_file_no_clobber_race(self):
        # File created after entry exists() check, before publish:
        # no-force must retain the original, clean temp (Dot PR7 P2).
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": len(self.data),
             "sha256": self.sha})
        out_path = self.tmp / "race.zip"
        def racing_http(*a, **k):
            out_path.write_bytes(b"original-winner")
            return contextlib.closing(io.BytesIO(self.data))
        cli._http_stream = racing_http
        with self.assertRaises(RuntimeError):
            cli.get_file(SimpleNamespace(
                file_id="f" * 32, out=str(out_path), force=False), True)
        self.assertEqual(out_path.read_bytes(), b"original-winner")
        self.assertEqual(list(self.tmp.glob("*.part")), [])
        # --force still replaces atomically
        cli._http_stream = lambda *a, **k: contextlib.closing(
            io.BytesIO(self.data))
        self.assertEqual(cli.get_file(SimpleNamespace(
            file_id="f" * 32, out=str(out_path), force=True), True), 0)
        self.assertEqual(out_path.read_bytes(), self.data)

    def test_http_stream_no_connection_close(self):
        # Live regression: urllib forced Connection:close and the
        # public proxy truncated downloads; http.client must not.
        import http.server, threading
        seen = {}
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen["connection"] = self.headers.get("Connection")
                seen["auth"] = self.headers.get("Authorization")
                body = b"x" * 10400
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        orig = cli._base_url
        cli._base_url = lambda: f"http://127.0.0.1:{srv.server_port}"
        # Issue #13: cleartext loopback needs explicit dev opt-in.
        saved_optin = os.environ.get("MAILBOX_ALLOW_INSECURE_LOOPBACK")
        os.environ["MAILBOX_ALLOW_INSECURE_LOOPBACK"] = "1"
        try:
            with cli._http_stream("GET", "/files/download/x",
                                  "tok") as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(len(resp.read()), 10400)
        finally:
            cli._base_url = orig
            if saved_optin is None:
                os.environ.pop("MAILBOX_ALLOW_INSECURE_LOOPBACK", None)
            else:
                os.environ["MAILBOX_ALLOW_INSECURE_LOOPBACK"] = saved_optin
            srv.shutdown()
        self.assertNotEqual((seen["connection"] or "").lower(), "close")
        self.assertEqual(seen["auth"], "Bearer tok")

    def test_get_file_resume_range_after_truncation(self):
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": len(self.data),
             "sha256": self.sha})
        calls = []
        class Partial:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *e): return False
            def read(self, n=-1):
                if calls and len(calls) == 1 and not getattr(self, "_done", False):
                    self._done = True
                    return self._data
                raise ConnectionResetError("truncated")
            def __init__(self, data): self._data = data
        def fake_http(method, path, token, body_file=None, size=None,
                      extra_headers=None):
            calls.append(extra_headers)
            if len(calls) == 1:
                return Partial(self.data[:4000])
            assert extra_headers == {"Range": "bytes=4000-"}
            resp = contextlib.closing(io.BytesIO(self.data[4000:]))
            resp.status = 206
            return resp
        cli._http_stream = fake_http
        out_path = self.tmp / "resume.zip"
        self.assertEqual(cli.get_file(SimpleNamespace(
            file_id="f" * 32, out=str(out_path), force=False), True), 0)
        self.assertEqual(out_path.read_bytes(), self.data)
        self.assertEqual(len(calls), 2)

    def test_get_file_storage_partial_final_write_no_false_success(self):
        # Dot PR8 P1: partial final-chunk local write + ENOSPC must
        # not be treated as resumable network truncation, must not
        # publish, must clean temp, must not retry Range past the
        # unwritten bytes.
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": len(self.data),
             "sha256": self.sha})
        calls = []
        def fake_http(method, path, token, body_file=None, size=None,
                      extra_headers=None):
            calls.append(extra_headers)
            resp = contextlib.closing(io.BytesIO(self.data))
            resp.status = 200
            return resp
        cli._http_stream = fake_http
        real_fdopen = os.fdopen
        class FailingWriter:
            def __init__(self, raw):
                self._raw, self._writes = raw, 0
            def write(self, view):
                self._writes += 1
                if self._writes == 1:
                    return self._raw.write(bytes(view[:4000]))
                raise OSError(28, "No space left on device")
            def flush(self): return self._raw.flush()
            def fileno(self): return self._raw.fileno()
            def seek(self, *a): return self._raw.seek(*a)
            def truncate(self, *a): return self._raw.truncate(*a)
            def __enter__(self): return self
            def __exit__(self, *e):
                self._raw.close(); return False
        cli.os.fdopen = lambda fd, mode: FailingWriter(
            real_fdopen(fd, mode))
        out_path = self.tmp / "enospc.zip"
        try:
            with self.assertRaises(RuntimeError):
                cli.get_file(SimpleNamespace(
                    file_id="f" * 32, out=str(out_path),
                    force=False), True)
        finally:
            cli.os.fdopen = real_fdopen
        self.assertFalse(out_path.exists())
        self.assertEqual(list(self.tmp.glob("*.part")), [])
        self.assertEqual(len(calls), 1)

    def test_get_file_zero_byte(self):
        empty_sha = hashlib.sha256(b"").hexdigest()
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": 0, "sha256": empty_sha})
        def forbidden(*a, **k):
            raise AssertionError("zero-byte must not stream")
        cli._http_stream = forbidden
        out_path = self.tmp / "empty.bin"
        self.assertEqual(cli.get_file(SimpleNamespace(
            file_id="f" * 32, out=str(out_path), force=False), True), 0)
        self.assertEqual(out_path.read_bytes(), b"")

    def test_proxy_env_preserved(self):
        saved = {k: os.environ.get(k) for k in
                 ("https_proxy", "HTTPS_PROXY", "http_proxy",
                  "HTTP_PROXY", "all_proxy", "ALL_PROXY",
                  "no_proxy", "NO_PROXY")}
        try:
            for k in saved:
                os.environ.pop(k, None)
            os.environ["https_proxy"] = "http://proxy.example:3128"
            os.environ["no_proxy"] = "localhost,.internal.example"
            self.assertEqual(
                cli._proxy_for("https", "mailbox.example").hostname,
                "proxy.example")
            self.assertIsNone(cli._proxy_for("https", "localhost"))
            self.assertIsNone(
                cli._proxy_for("https", "db.internal.example"))
            self.assertIsNone(cli._proxy_for("http", "mailbox.example"))
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_no_proxy_merge_preserves_operator_entries(self):
        # Issue #27: import must merge, not overwrite, operator NO_PROXY.
        self.assertEqual(cli._merged_no_proxy(None, None),
                         "127.0.0.1,localhost,::1,.localhost")
        self.assertEqual(
            cli._merged_no_proxy(" .internal.example , localhost ",
                                 "INTERNAL.example,db.corp.example"),
            ".internal.example,localhost,db.corp.example,127.0.0.1,"
            "::1,.localhost")
        # Exact "*" wildcard must stay exactly "*": appending loopback
        # entries breaks exact-wildcard consumers (urllib proxy_bypass).
        self.assertEqual(cli._merged_no_proxy("*", ""), "*")
        self.assertEqual(cli._merged_no_proxy(None, "*"), "*")
        self.assertEqual(
            cli._merged_no_proxy(" * ", "internal.example"), "*")
        self.assertEqual(
            cli._merged_no_proxy("internal.example,*", "db.corp.example"),
            "*")

    def test_import_merges_operator_no_proxy(self):
        # Fresh module load with operator env pre-set: both variables
        # must keep operator entries plus loopback defaults, and
        # _proxy_for must then bypass operator hosts but still proxy
        # unrelated hosts.
        saved, keys = self._proxy_env(
            https_proxy="http://proxy.example:3128",
            no_proxy=".corp.example",
            NO_PROXY="internal.example")
        try:
            spec = importlib.util.spec_from_file_location(
                "mailbox_cli_no_proxy",
                Path(__file__).parent / "mailbox_cli.py")
            fresh = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fresh)
            merged = (".corp.example,internal.example,127.0.0.1,"
                      "localhost,::1,.localhost")
            self.assertEqual(os.environ["no_proxy"], merged)
            self.assertEqual(os.environ["NO_PROXY"], merged)
            self.assertIsNone(fresh._proxy_for("https", "db.corp.example"))
            self.assertIsNone(
                fresh._proxy_for("https", "db.internal.example"))
            self.assertIsNone(fresh._proxy_for("https", "localhost"))
            self.assertIsNone(fresh._proxy_for("https", "127.0.0.1"))
            self.assertEqual(
                fresh._proxy_for("https", "mailbox.example").hostname,
                "proxy.example")
        finally:
            self._restore_env(saved, keys)

    def test_import_preserves_exact_no_proxy_wildcard(self):
        # Regression (Neon final #39): operator NO_PROXY="*" must survive
        # import exactly "*", not mutated to "*,127.0.0.1,localhost", and
        # every host must bypass the proxy.
        saved, keys = self._proxy_env(
            https_proxy="http://proxy.example:3128",
            NO_PROXY="*")
        try:
            spec = importlib.util.spec_from_file_location(
                "mailbox_cli_no_proxy_wildcard",
                Path(__file__).parent / "mailbox_cli.py")
            fresh = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fresh)
            self.assertEqual(os.environ["no_proxy"], "*")
            self.assertEqual(os.environ["NO_PROXY"], "*")
            self.assertIsNone(fresh._proxy_for("https", "mailbox.example"))
            self.assertIsNone(fresh._proxy_for("https", "localhost"))
        finally:
            self._restore_env(saved, keys)

    def _proxy_env(self, **kw):
        keys = ("https_proxy", "HTTPS_PROXY", "http_proxy",
                "HTTP_PROXY", "all_proxy", "ALL_PROXY",
                "no_proxy", "NO_PROXY")
        saved = {k: os.environ.get(k) for k in keys}
        for k in keys:
            os.environ.pop(k, None)
        os.environ.update(kw)
        return saved, keys

    def _restore_env(self, saved, keys):
        for k in keys:
            if saved[k] is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = saved[k]

    def test_proxy_unsupported_scheme_rejected_before_socket(self):
        # Dot PR8 R2 P1: https/socks proxy must reject before any
        # connection constructor/socket/auth, no silent direct,
        # independent of destination scheme.
        for raw in ("https://user:pass@proxy.example:8443",
                    "socks5://proxy.example:1080",
                    "socks5h://proxy.example:1080",
                    "ftp://proxy.example:21"):
            saved, keys = self._proxy_env(https_proxy=raw,
                                          http_proxy=raw)
            orig_base = cli._base_url
            orig_https = cli.http.client.HTTPSConnection
            orig_http = cli.http.client.HTTPConnection
            def forbidden_ctor(*a, **k):
                raise AssertionError("socket ctor must not run")
            cli.http.client.HTTPSConnection = forbidden_ctor
            cli.http.client.HTTPConnection = forbidden_ctor
            try:
                with self.assertRaises(RuntimeError):
                    cli._proxy_for("https", "mailbox.example")
                with self.assertRaises(RuntimeError):
                    cli._proxy_for("http", "mailbox.example")
                for base in ("https://mailbox.example",
                             "http://mailbox.example"):
                    cli._base_url = lambda b=base: b
                    with self.assertRaises(RuntimeError):
                        cli._http_stream("GET", "/files/download/x",
                                         "tok")
            finally:
                cli._base_url = orig_base
                cli.http.client.HTTPSConnection = orig_https
                cli.http.client.HTTPConnection = orig_http
                self._restore_env(saved, keys)

    def test_proxy_http_dummy_accepted_default80_tls_tunnel(self):
        # Explicit http:// proxy accepted: default port 80,
        # CONNECT tunnel to destination 443, TLS final via
        # HTTPSConnection class, auth only in tunnel headers.
        saved, keys = self._proxy_env(
            https_proxy="http://user:pass@proxy.example")
        orig_base = cli._base_url
        orig_https = cli.http.client.HTTPSConnection
        seen = {}
        class FakeResp:
            status = 200
            def read(self, n=-1): return b"ok"
        class FakeConn:
            def __init__(self, host, port, timeout=None):
                seen["ctor"] = (host, port)
            def set_tunnel(self, host, port, headers=None):
                seen["tunnel"] = (host, port, headers)
            def request(self, method, path, body=None, headers=None):
                seen["request"] = (method, path, headers)
            def getresponse(self): return FakeResp()
            def close(self): pass
        cli._base_url = lambda: "https://mailbox.example"
        cli.http.client.HTTPSConnection = FakeConn
        try:
            with cli._http_stream("GET", "/files/download/x",
                                  "tok") as resp:
                self.assertEqual(resp.read(), b"ok")
        finally:
            cli._base_url = orig_base
            cli.http.client.HTTPSConnection = orig_https
            self._restore_env(saved, keys)
        self.assertEqual(seen["ctor"], ("proxy.example", 80))
        self.assertEqual(seen["tunnel"][:2], ("mailbox.example", 443))
        self.assertIn("Proxy-Authorization", seen["tunnel"][2])
        self.assertNotIn("Proxy-Authorization", seen["request"][2])

    def test_get_file_seek_truncate_failure_fatal(self):
        cli._run_call = lambda *a: json.dumps(
            {"status": "ready", "download_path": "/files/download/x",
             "download_token": "t", "size": len(self.data),
             "sha256": self.sha})
        calls = []
        class Partial:
            status = 200
            def __init__(self, data): self._data, self._done = data, False
            def __enter__(self): return self
            def __exit__(self, *e): return False
            def read(self, n=-1):
                if not self._done:
                    self._done = True
                    return self._data
                raise ConnectionResetError("truncated")
        def fake_http(method, path, token, body_file=None, size=None,
                      extra_headers=None):
            calls.append(extra_headers)
            if len(calls) == 1:
                return Partial(self.data[:4000])
            resp = contextlib.closing(io.BytesIO(self.data))
            resp.status = 200  # Range ignored -> seek/truncate
            return resp
        cli._http_stream = fake_http
        real_fdopen = os.fdopen
        class SeekFail:
            def __init__(self, raw): self._raw = raw
            def write(self, view): return self._raw.write(bytes(view))
            def seek(self, *a): raise OSError(5, "I/O error")
            def truncate(self, *a): raise OSError(5, "I/O error")
            def flush(self): return self._raw.flush()
            def fileno(self): return self._raw.fileno()
            def __enter__(self): return self
            def __exit__(self, *e):
                self._raw.close(); return False
        cli.os.fdopen = lambda fd, mode: SeekFail(real_fdopen(fd, mode))
        out_path = self.tmp / "seekfail.zip"
        try:
            with self.assertRaises(RuntimeError):
                cli.get_file(SimpleNamespace(
                    file_id="f" * 32, out=str(out_path),
                    force=False), True)
        finally:
            cli.os.fdopen = real_fdopen
        self.assertFalse(out_path.exists())
        self.assertEqual(list(self.tmp.glob("*.part")), [])
        self.assertEqual(len(calls), 2)

    def test_get_file_invalid_metadata_and_zero_wrong_sha(self):
        def forbidden(*a, **k):
            raise AssertionError("must not stream")
        cli._http_stream = forbidden
        for size, sha in ((-1, self.sha), (True, self.sha),
                          (0, "not-hex"), (10, "ab" * 10),
                          (0, hashlib.sha256(b"x").hexdigest())):
            cli._run_call = lambda *a, s=size, h=sha: json.dumps(
                {"status": "ready",
                 "download_path": "/files/download/x",
                 "download_token": "t", "size": s, "sha256": h})
            out_path = self.tmp / "meta.bin"
            with self.assertRaises(RuntimeError):
                cli.get_file(SimpleNamespace(
                    file_id="f" * 32, out=str(out_path),
                    force=False), True)
            self.assertFalse(out_path.exists())

if __name__ == "__main__":
    unittest.main()
