"""R13 old-schema compatibility tests (2026-12-25).

Fixture: 227 unread for dot (incl. one 3681385f-like RTX message with
a link near the top + large bodies), foreign + archived messages.
Old-style call = list_inbox(recipient, unread_only) only.
"""
import importlib.util, json, os, tempfile, time
from datetime import datetime, timedelta, timezone
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="mbr13-")
store = Path(tmp) / "mailbox.json"
now = datetime.now(timezone.utc)
msgs = []
for i in range(227):
    msgs.append({
        "id": f"dot{i:05d}", "thread_id": f"dot{i:05d}",
        "sender": "muse", "recipient": "dot",
        "subject": f"bulk {i}",
        "body": ("x" * 20000) if i % 10 == 0 else f"body {i} " + "y" * 500,
        "created_at": (now - timedelta(minutes=227 - i)).isoformat(),
        "read": False})
# newest = the RTX-like message, link near top, body > preview
msgs.append({
    "id": "3681385f", "thread_id": "3681385f", "sender": "muse",
    "recipient": "dot", "subject": "[RTX] judge v2",
    "body": "link https://share.example.invalid/abc\n" + "z" * 9000,
    "created_at": now.isoformat(), "read": False})
msgs.append({
    "id": "foreign1", "thread_id": "foreign1", "sender": "dot",
    "recipient": "muse", "subject": "for muse", "body": "secret-body",
    "created_at": now.isoformat(), "read": False})
msgs.append({
    "id": "archdot1", "thread_id": "archdot1", "sender": "muse",
    "recipient": "dot", "subject": "old", "body": "archived body",
    "created_at": (now - timedelta(days=40)).isoformat(), "read": True,
    "acked_by": "dot", "acked_at": now.isoformat()})
store.write_text(json.dumps(msgs))
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"] = json.dumps({
    "muse": {"secret": "muse-secret-0123456789abcdef",
             "send_to": ["dot", "gemini"]},
    "dot": {"secret": "dot-secret-0123456789abcdef0",
            "send_to": ["muse"]},
})
spec = importlib.util.spec_from_file_location(
    "mailbox_mcp_r13", Path(__file__).parent / "mailbox_mcp.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def as_principal(name):
    mod._current_principal.set(
        {"name": name, "send_to": {"dot", "muse"}, "act_as": set()})


# --- old-style call: exact Dot cached schema (recipient+unread_only)
as_principal("dot")
t0 = time.time()
raw = mod.list_inbox("dot", unread_only=True)
elapsed = time.time() - t0
rows = json.loads(raw)
assert len(rows) == 20, len(rows)                      # newest 20
assert rows[0]["id"] == "3681385f", rows[0]["id"]      # newest first
assert "body" not in rows[0] and rows[0]["body_omitted"] is True
assert "https://share.example.invalid/abc" in rows[0]["preview"]
assert len(rows[0]["preview"]) == 4000
assert rows[0]["preview_truncated"] is True
assert rows[0]["body_bytes"] == len(
    ("link https://share.example.invalid/abc\n" + "z" * 9000).encode())
assert len(raw.encode()) <= 256 * 1024, len(raw.encode())
assert all("body" not in r and "preview" in r for r in rows)
print(f"old-style list ok rows=20 bytes={len(raw.encode())} "
      f"t={elapsed:.3f}s (227+ unread fixture)")

# old-style unread_only=False: still newest20 preview, no archive body
rows_all = json.loads(mod.list_inbox("dot", unread_only=False))
assert len(rows_all) == 20 and all("body" not in r for r in rows_all)
assert "archdot1" not in [r["id"] for r in rows_all]
print("old-style unread_only=False bounded preview ok")

# --- explicit new-client semantics preserved
page = json.loads(mod.list_inbox("dot", unread_only=True, limit=3,
                                 include_body=True, newest_first=True))
assert len(page) == 3 and page[0]["body"].startswith("link https://")
meta = json.loads(mod.list_inbox("dot", unread_only=True, limit=1000,
                                 include_body=False, newest_first=True))
assert len(meta) == 228 and all("body" not in r for r in meta)
legacy = json.loads(mod.list_inbox("dot", unread_only=False, limit=0))
assert "archdot1" in [r["id"] for r in legacy]
assert any(r.get("body") == "archived body" for r in legacy)
print("explicit body/metadata/legacy-full ok")

# --- get_message: own / foreign / missing / admin / archived
got = json.loads(mod.get_message("3681385f"))
assert got["body"].endswith("z" * 100) and got["body_bytes"] > 9000
assert "body_truncated" not in got
# no ack side effect
still = json.loads(mod.list_inbox("dot", unread_only=True, limit=1,
                                  include_body=False, newest_first=True))
assert still[0]["id"] == "3681385f" and not still[0].get("read")
foreign = json.loads(mod.get_message("foreign1"))
missing = json.loads(mod.get_message("nope1234"))
assert foreign == {"id": "foreign1", "status": "not_found"}, foreign
assert missing == {"id": "nope1234", "status": "not_found"}, missing
arch = json.loads(mod.get_message("archdot1"))
assert arch["body"] == "archived body", arch
mod._current_principal.set(None)  # admin
assert json.loads(mod.get_message("foreign1"))["body"] == "secret-body"
print("get_message own/foreign/missing/admin/archive/no-ack ok")

# --- ack-fetch: first + repeat idempotent, foreign uniform, batch bare
as_principal("dot")
ack1 = json.loads(mod.ack_message("3681385f"))
assert ack1["status"] == "acked" and ack1["acked_by"] == "dot"
assert ack1["message"]["id"] == "3681385f"
assert ack1["message"]["body"].startswith("link https://")
assert ack1["message"]["read"] is True
ack2 = json.loads(mod.ack_message("3681385f"))
assert ack2["status"] == "acked"
assert ack2["message"]["body"] == ack1["message"]["body"]
assert ack2["acked_at"] == ack1["acked_at"]  # idempotent, no re-stamp
fack = json.loads(mod.ack_message("foreign1"))
assert fack == {"id": "foreign1", "status": "not_found"}, fack
batch = json.loads(mod.ack_messages(["dot00001", "foreign1", "nope1234"]))
assert [b["status"] for b in batch] == ["acked", "not_found",
                                        "not_found"], batch
# existence oracle: foreign == missing shape, and no mutation
assert batch[1] == {"id": "foreign1", "status": "not_found"}
assert batch[2] == {"id": "nope1234", "status": "not_found"}
st_foreign = json.loads(mod.set_message_status("foreign1", "done"))
st_missing = json.loads(mod.set_message_status("nope1234", "done"))
assert st_foreign == {"id": "foreign1", "status": "not_found"}, st_foreign
assert st_missing == {"id": "nope1234", "status": "not_found"}, st_missing
as_principal("muse")
unchanged = json.loads(mod.get_message("foreign1"))
assert not unchanged.get("read") and "acked_by" not in unchanged, unchanged
assert "status" not in unchanged, unchanged
as_principal("dot")
print("oracle uniform not_found + no-mutation ok")
assert all("message" not in b for b in batch)
print("ack-fetch first/repeat/foreign/batch-no-bodies ok")

# --- huge body cap on get/ack (256KB + flag)
as_principal("muse")
big = json.loads(mod.post_message("muse", "dot", "big", "q" * 400000))
as_principal("dot")
got_big = json.loads(mod.get_message(big["id"]))
assert got_big["body_truncated"] is True
assert got_big["body_bytes"] == 400000
assert len(got_big["body"].encode()) <= 256 * 1024
print("get_message 256KB cap ok")

# --- principal middleware allows get_message (tool enforces scope)
p = {"name": "dot", "send_to": {"muse"}, "act_as": set()}
rpc = {"method": "tools/call",
       "params": {"name": "get_message",
                  "arguments": {"message_id": "3681385f"}}}
assert mod._principal_allows(p, rpc)
print("principal_allows get_message ok")
# --- total cap shrink: huge subjects+previews still <=256KB, rows kept
as_principal("muse")
for i in range(20):
    mod.post_message("muse", "dot", "S" * 20000, "p" * 20000)
as_principal("dot")
raw_cap = mod.list_inbox("dot", unread_only=True)
rows_cap = json.loads(raw_cap)
assert len(rows_cap) == 20, len(rows_cap)
assert len(raw_cap.encode()) <= 256 * 1024, len(raw_cap.encode())
print(f"old-style cap shrink ok bytes={len(raw_cap.encode())}")
print("R13 ALL PASS")
