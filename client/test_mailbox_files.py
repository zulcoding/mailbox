"""CLI send-file/get-file: streaming helpers, token never printed,
overwrite refusal, sha256 verify. No network (fakes injected)."""
import contextlib, hashlib, importlib.util, io, json, tempfile, unittest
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

if __name__ == "__main__":
    unittest.main()
