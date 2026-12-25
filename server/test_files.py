"""File attachment tests: streaming disk blobs, scoped principals,
oracle-free foreign/missing/expired, attach-once. Light CPU."""
import asyncio, hashlib, importlib.util, json, os, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="mbfiles-")
store = Path(tmp) / "mailbox.json"
store.write_text("[]")
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_FILES_DIR"] = str(Path(tmp) / "files")
os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"] = json.dumps({
    "muse": {"secret": "muse-secret-0123456789abcdef",
             "send_to": ["dot", "gemini"]},
    "dot": {"secret": "dot-secret-0123456789abcdef0",
            "send_to": ["muse"]},
    "gemini": {"secret": "gemini-secret-0123456789abcd",
               "send_to": ["muse"]},
})
spec = importlib.util.spec_from_file_location(
    "mailbox_mcp_files", Path(__file__).parent / "mailbox_mcp.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod._db()

SEND = {"muse": {"dot", "gemini"}, "dot": {"muse"}, "gemini": {"muse"}}

def as_principal(name):
    mod._current_principal.set(
        {"name": name, "send_to": SEND[name], "act_as": set()})

class FakeRequest:
    def __init__(self, file_id, token="", chunks=()):
        self.path_params = {"file_id": file_id}
        self.headers = {"authorization": "Bearer " + token} if token else {}
        self._chunks = chunks
    async def stream(self):
        for c in self._chunks:
            yield c

def upload(fid, token, data, chunk=65536):
    chunks = [data[i:i + chunk] for i in range(0, len(data), chunk)] or [b""]
    return asyncio.run(mod.file_upload(FakeRequest(fid, token, chunks)))

def download(fid, token):
    return asyncio.run(mod.file_download(FakeRequest(fid, token)))

def body_of(resp):
    return json.loads(resp.body.decode())

def sha(data):
    return hashlib.sha256(data).hexdigest()

# --- scope: dot->muse ok, dot->gemini forbidden (tool + principal gate)
as_principal("dot")
data = b"hello dot file\n" * 100
created = json.loads(mod.create_file_upload(
    "muse", "../../etc/passwd", len(data), sha(data)))
assert created["status"] == "pending", created
assert created["filename"] == "passwd", created  # traversal stripped
fid, utok = created["file_id"], created["upload_token"]
forbidden = json.loads(mod.create_file_upload(
    "gemini", "x.bin", 1, sha(b"x")))
assert forbidden["code"] == 403, forbidden
rpc = {"method": "tools/call", "params": {
    "name": "create_file_upload",
    "arguments": {"recipient": "gemini", "filename": "x", "size": 1,
                  "sha256": sha(b"x")}}}
assert not mod._principal_allows(
    {"name": "dot", "send_to": {"muse"}, "act_as": set()}, rpc)
rpc["params"]["arguments"]["recipient"] = "muse"
assert mod._principal_allows(
    {"name": "dot", "send_to": {"muse"}, "act_as": set()}, rpc)
print("scope + traversal sanitize ok")

# --- wrong token = same 404 as missing; good upload streams to disk
assert upload(fid, "wrong-token", data).status_code == 404
assert upload("0" * 32, utok, data).status_code == 404
resp = upload(fid, utok, data)
assert resp.status_code == 200 and body_of(resp)["status"] == "ready", resp.body
blob = Path(tmp) / "files" / (fid + ".bin")
assert blob.read_bytes() == data
assert oct(blob.stat().st_mode)[-3:] == "600"
assert oct(blob.parent.stat().st_mode)[-3:] == "700"
# token reuse after success rejected (one-time)
assert upload(fid, utok, data).status_code == 404
print("upload stream + one-time token ok")

# --- attach once, metadata in list, no token/path leak
posted = json.loads(mod.post_message(
    "dot", "muse", "file for you", "see attachment",
    attachment_ids=[fid]))
assert posted["status"] == "posted", posted
again = json.loads(mod.post_message(
    "dot", "muse", "again", "double attach", attachment_ids=[fid]))
assert again["code"] == 400, again
as_principal("muse")
inbox = json.loads(mod.list_inbox("muse", unread_only=False, limit=10,
                                  include_body=True))
att = [m for m in inbox if m.get("attachments")][0]["attachments"][0]
assert att == {"file_id": fid, "filename": "passwd", "size": len(data),
               "sha256": sha(data),
               "content_type": "application/octet-stream"}, att
assert "token" not in json.dumps(inbox) and str(tmp) not in json.dumps(inbox)
print("attach-once + metadata-only projection ok")

# --- download: recipient only, oracle-free, byte-identical + range
as_principal("gemini")
assert json.loads(mod.create_file_download(fid))["status"] == "not_found"
assert json.loads(mod.create_file_download("0" * 32))["status"] == "not_found"
as_principal("dot")  # sender is not recipient
assert json.loads(mod.create_file_download(fid))["status"] == "not_found"
as_principal("muse")
dl = json.loads(mod.create_file_download(fid))
assert dl["status"] == "ready" and dl["sha256"] == sha(data), dl
assert download(fid, "wrong").status_code == 404
assert download("0" * 32, dl["download_token"]).status_code == 404
resp = download(fid, dl["download_token"])
assert resp.status_code == 200
assert resp.headers["x-content-type-options"] == "nosniff"
assert "attachment" in resp.headers["content-disposition"]
async def _collect(r, headers=()):
    chunks, status = [], {}
    async def receive():
        await asyncio.sleep(3600)  # never disconnect; task is cancelled
        return {"type": "http.disconnect"}
    async def send(msg):
        if msg["type"] == "http.response.start":
            status["code"] = msg["status"]
            status["headers"] = {k.decode(): v.decode()
                                 for k, v in msg["headers"]}
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
    await r({"type": "http", "method": "GET", "headers": list(headers)},
            receive, send)
    return status, b"".join(chunks)
st, got = asyncio.run(_collect(resp))
assert st["code"] == 200, st
# Range request (retry/resume) served by FileResponse
resp_r = download(fid, dl["download_token"])
st, part = asyncio.run(_collect(
    resp_r, headers=[(b"range", b"bytes=0-9")]))
assert st["code"] == 206 and part == data[:10], (st, part)
assert got == data
# new download token invalidates old
dl2 = json.loads(mod.create_file_download(fid))
assert download(fid, dl["download_token"]).status_code == 404
assert download(fid, dl2["download_token"]).status_code == 200
print("download scope/oracle/bytes/token-rotation ok")

# --- mismatch + oversize discard, attach wrong recipient/sender
as_principal("muse")
bad = json.loads(mod.create_file_upload("dot", "bad.bin", 4, sha(b"good")))
resp = upload(bad["file_id"], bad["upload_token"], b"evil")
assert resp.status_code == 422, resp.body
assert mod._file_row(bad["file_id"]) is None
assert not (Path(tmp) / "files" / (bad["file_id"] + ".part")).exists()
over = json.loads(mod.create_file_upload("dot", "over.bin", 2, sha(b"ab")))
resp = upload(over["file_id"], over["upload_token"], b"abc")
assert resp.status_code == 422 and mod._file_row(over["file_id"]) is None
toolarge = json.loads(mod.create_file_upload(
    "dot", "big.bin", mod._file_max_bytes() + 1, sha(b"x")))
assert toolarge["code"] == 413, toolarge
ok = json.loads(mod.create_file_upload("dot", "ok.bin", 2, sha(b"ab")))
assert upload(ok["file_id"], ok["upload_token"], b"ab").status_code == 200
wrong_recip = json.loads(mod.post_message(
    "muse", "gemini", "s", "b", attachment_ids=[ok["file_id"]]))
assert wrong_recip["code"] == 400, wrong_recip
as_principal("dot")
wrong_sender = json.loads(mod.post_message(
    "dot", "muse", "s", "b", attachment_ids=[ok["file_id"]]))
assert wrong_sender["code"] == 400, wrong_sender
print("mismatch/oversize/wrong-pair attach ok")

# --- expired pending + ready cleanup bounded; expired = not_found
as_principal("muse")
exp = json.loads(mod.create_file_upload("dot", "exp.bin", 2, sha(b"ab")))
past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
with mod._db_lock:
    conn = mod._db()
    conn.execute("UPDATE files SET upload_expires_at=? WHERE id=?",
                 (past, exp["file_id"]))
    conn.execute("UPDATE files SET expires_at=? WHERE id=?",
                 (past, ok["file_id"]))
    conn.commit()
assert upload(exp["file_id"], exp["upload_token"], b"ab").status_code == 404
as_principal("dot")
assert json.loads(mod.create_file_download(
    ok["file_id"]))["status"] == "not_found"
cleaned = json.loads(mod.cleanup_expired_files(limit=1))
assert cleaned["cleaned"] == 1, cleaned  # bounded
cleaned = json.loads(mod.cleanup_expired_files(limit=100))
assert cleaned["cleaned"] >= 1, cleaned
assert not (Path(tmp) / "files" / (ok["file_id"] + ".bin")).exists()
print("expiry oracle + bounded cleanup ok")

# --- 5MiB patterned stream, chunked (no whole-file API in path)
as_principal("dot")
big = (b"0123456789abcdef" * 4096) * 80  # 5 MiB
assert len(big) == 5 * 1024 * 1024
created = json.loads(mod.create_file_upload(
    "muse", "big.zip", len(big), sha(big), "application/zip"))
resp = upload(created["file_id"], created["upload_token"], big,
              chunk=262144)
assert resp.status_code == 200, resp.body
as_principal("muse")
dl = json.loads(mod.create_file_download(created["file_id"]))
resp = download(created["file_id"], dl["download_token"])
st, got_big = asyncio.run(_collect(resp))
assert st["code"] == 200 and sha(got_big) == sha(big)
print("5MiB chunked stream ok")

# --- quota / pending caps via env
os.environ["MAILBOX_FILE_MAX_PENDING"] = "1"
as_principal("dot")
one = json.loads(mod.create_file_upload("muse", "a.bin", 1, sha(b"a")))
assert one["status"] == "pending", one
two = json.loads(mod.create_file_upload("muse", "b.bin", 1, sha(b"b")))
assert two["code"] == 429, two
del os.environ["MAILBOX_FILE_MAX_PENDING"]
print("pending cap ok")

# --- cancellation mid-upload: cleanup + token retry (Gemini PR2 84)
as_principal("dot")
cdata = b"cancel-me" * 100
ccreated = json.loads(mod.create_file_upload(
    "muse", "cancel.bin", len(cdata), sha(cdata)))
class CancelRequest(FakeRequest):
    async def stream(self):
        yield cdata[:10]
        raise asyncio.CancelledError()
try:
    asyncio.run(mod.file_upload(
        CancelRequest(ccreated["file_id"], ccreated["upload_token"])))
    raise AssertionError("CancelledError must re-raise, not become 400")
except asyncio.CancelledError:
    pass
row = mod._file_row(ccreated["file_id"])
assert row["state"] == "pending", row["state"]  # not stuck uploading
assert not (Path(tmp) / "files" / (ccreated["file_id"] + ".part")).exists()
# same token retries successfully after cancellation
resp = upload(ccreated["file_id"], ccreated["upload_token"], cdata)
assert resp.status_code == 200, resp.body
print("cancel cleanup + token retry ok")

# --- orphan .part/.bin of expired uploading row cleaned bounded
as_principal("muse")
orph = json.loads(mod.create_file_upload("dot", "orph.bin", 2, sha(b"ab")))
for ext in (".part", ".bin"):
    (Path(tmp) / "files" / (orph["file_id"] + ext)).write_bytes(b"ab")
past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
with mod._db_lock:
    conn = mod._db()
    conn.execute("UPDATE files SET state='uploading',"
                 " upload_expires_at=? WHERE id=?",
                 (past, orph["file_id"]))
    conn.commit()
cleaned = json.loads(mod.cleanup_expired_files(limit=100))
assert cleaned["cleaned"] >= 1, cleaned
assert mod._file_row(orph["file_id"]) is None
for ext in (".part", ".bin"):
    assert not (Path(tmp) / "files" / (orph["file_id"] + ext)).exists()
print("orphan expired uploading cleanup ok")

# --- legacy-admin transport: explicit sender required (Dot PR7 P2)
mod._current_principal.set(None)
admin_created = json.loads(mod.create_file_upload(
    "dot", "admin.bin", 2, sha(b"ab"), sender="muse"))
assert admin_created["status"] == "pending", admin_created
admin_empty = json.loads(mod.create_file_upload(
    "dot", "admin2.bin", 2, sha(b"ab")))
assert admin_empty["code"] == 403, admin_empty
print("admin explicit-sender create_file_upload ok")
print("ALL FILE TESTS PASS")
