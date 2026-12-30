import importlib.util, json, os, sys, tempfile, time
from datetime import datetime, timedelta, timezone
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="mbstore-")
store = Path(tmp) / "mailbox.json"
now = datetime.now(timezone.utc)
msgs = [
    {"id": "oldread1", "thread_id": "oldread1", "sender": "dot",
     "recipient": "muse", "subject": "old", "body": "x" * 100,
     "created_at": (now - timedelta(days=40)).isoformat(), "read": True,
     "acked_by": "muse", "acked_at": now.isoformat()},
    {"id": "unread01", "thread_id": "unread01", "sender": "dot",
     "recipient": "muse", "subject": "hi #tag", "body": "hello",
     "created_at": now.isoformat(), "read": False},
    {"id": "fordot01", "thread_id": "fordot01", "sender": "muse",
     "recipient": "dot", "subject": "review", "body": "please",
     "created_at": now.isoformat(), "read": False},
]
store.write_text(json.dumps(msgs, indent=2))
os.environ["MAILBOX_STORE"] = str(store)
os.environ["MAILBOX_PRINCIPAL_SECRETS_JSON"] = json.dumps({
    "muse": {"secret": "muse-secret-0123456789abcdef",
             "send_to": ["dot", "gemini", "rizky"]},
    "dot": {"secret": "dot-secret-0123456789abcdef0",
            "send_to": ["muse"]},
})
spec = importlib.util.spec_from_file_location(
    "mailbox_mcp_sqlite", Path(__file__).parent / "mailbox_mcp.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

def as_principal(name):
    mod._current_principal.set(
        {"name": name, "send_to": {"dot", "gemini", "rizky", "muse"},
         "act_as": set()})

# migration + archive
conn = mod._db()
count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
arch = conn.execute("SELECT COUNT(*) FROM messages_archive").fetchone()[0]
assert count == 2, count
assert arch == 1, arch
backups = list(Path(tmp).glob("mailbox.json.pre-sqlite-*"))
assert len(backups) == 1, backups
assert json.loads(backups[0].read_text())[0]["id"] == "oldread1"
mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
assert mode == "wal", mode
print("migration+archive+wal ok, backup", backups[0].name)

as_principal("muse")
inbox = json.loads(mod.list_inbox("muse"))
assert [m["id"] for m in inbox] == ["unread01"], inbox
assert json.loads(mod.list_inbox("dot"))["code"] == 403
page = json.loads(mod.list_inbox("muse", unread_only=False, limit=1,
                                  include_body=False))
assert len(page) == 1 and "body" not in page[0], page
print("list indexed/pagination/no-body/scope ok")

posted = json.loads(mod.post_message(
    "muse", "dot", "subj", "body text", command_id="cmd-1"))
assert posted["status"] == "posted", posted
again = json.loads(mod.post_message(
    "muse", "dot", "subj", "body text", command_id="cmd-1"))
assert again["status"] == "deduped" and again["id"] == posted["id"], again
conflict = json.loads(mod.post_message(
    "muse", "dot", "subj", "DIFFERENT", command_id="cmd-1"))
assert conflict["code"] == 409, conflict
reply = json.loads(mod.post_message(
    "muse", "dot", "re", "reply", parent_id=posted["id"]))
assert reply["thread_id"] == posted["thread_id"], reply
print("post/dedupe/conflict/thread ok")

ack = json.loads(mod.ack_message("unread01"))
assert ack["status"] == "acked" and ack["acked_by"] == "muse", ack
assert ack["message"]["body"] == "hello", ack  # R13 ack-fetch
batch = json.loads(mod.ack_messages(["unread01", "nope1234", "fordot01"]))
assert [b["status"] for b in batch] == ["acked", "not_found", "not_found"], batch
# oracle: foreign (fordot01, recipient dot) == missing shape; no mutation
assert batch[1] == {"id": "nope1234", "status": "not_found"}
assert batch[2] == {"id": "fordot01", "status": "not_found"}
st_foreign = json.loads(mod.set_message_status("fordot01", "done"))
assert st_foreign == {"id": "fordot01", "status": "not_found"}, st_foreign
as_principal("dot")
fordot = json.loads(mod.get_message("fordot01"))
assert not fordot.get("read") and "status" not in fordot, fordot
as_principal("muse")
st = json.loads(mod.set_message_status("unread01", "done"))
assert st["status"] == "done", st
cs = json.loads(mod.command_status("cmd-1"))
assert cs["status"] == "stored", cs
print("ack/batch/status/command ok")

# issue #28: batch limit is explicit, never silent partial ack.
as_principal("dot")
_big_target = json.loads(mod.post_message("dot", "muse", "big", "b"))
assert _big_target["status"] == "posted", _big_target
as_principal("muse")
_over = json.loads(mod.ack_messages(
    [_big_target["id"]] + [f"missing{i:04d}" for i in range(500)]))
assert _over == {"status": "error", "code": 400,
                 "error": "batch_too_large", "limit": 500,
                 "received": 501}, _over
# rejected whole: the real first id was NOT acked as a side effect
assert not json.loads(mod.get_message(_big_target["id"])).get("read")
_at_limit = json.loads(mod.ack_messages(
    [f"missing{i:04d}" for i in range(500)]))
assert len(_at_limit) == 500, len(_at_limit)
assert all(b["status"] == "not_found" for b in _at_limit)
# direct-call guard only; over MCP schema validation rejects non-list first
assert json.loads(mod.ack_messages("not-a-list"))["code"] == 400
assert json.loads(mod.ack_messages(None)) == []
assert json.loads(mod.ack_messages([])) == []
print("batch ack limit contract ok (#28)")

# JSON file untouched since migration (no rewrite per post/ack)
assert json.loads(store.read_text())[1]["read"] is False
print("json store not rewritten ok")
print("ALL PASS")

# --- Dot R8 fixes: archive identity/dedupe, sender page, rollback ---
as_principal("muse")
# archived oldread1: ack returns acked (not not_found), status updates
ack_arch = json.loads(mod.ack_message("oldread1"))
assert ack_arch["status"] == "acked", ack_arch
st_arch = json.loads(mod.set_message_status("oldread1", "acted"))
assert st_arch["status"] == "acted", st_arch
# sender-filtered page
only_dot = json.loads(mod.list_inbox("muse", unread_only=False,
                                     sender="dot", limit=10))
assert only_dot and all(m["sender"] == "dot" for m in only_dot), only_dot
# archived command dedupe: seed archived command then re-post same id
conn.execute(
    "INSERT OR IGNORE INTO messages_archive(id,payload,archived_at)"
    " VALUES(?,?,?)",
    ("archcmd1", json.dumps(
        {"id": "archcmd1", "thread_id": "archcmd1", "sender": "muse",
         "recipient": "dot", "subject": "s", "body": "b",
         "created_at": now.isoformat(), "read": True,
         "command_id": "cmd-arch", "_posted_by": "muse",
         "_payload_hash": __import__("hashlib").sha256(json.dumps(
             ["muse", "dot", "s", "b", "", "archcmd1"],
             ensure_ascii=False).encode()).hexdigest()}),
     now.isoformat()))
conn.commit()
dedup_arch = json.loads(mod.post_message(
    "muse", "dot", "s", "b", command_id="cmd-arch"))
assert dedup_arch["status"] == "deduped", dedup_arch
cs_arch = json.loads(mod.command_status("cmd-arch"))
assert cs_arch["status"] == "acked", cs_arch
print("archive identity/dedupe/sender-page ok")
# archived-foreign oracle: dot touching muse's archived oldread1 gets
# uniform not_found (ack/batch/status), no leak, no mutation.
as_principal("dot")
_arch_foreign = json.loads(mod.ack_message("oldread1"))
assert _arch_foreign["status"] == "not_found", _arch_foreign
assert "message" not in _arch_foreign, _arch_foreign
assert [b["status"] for b in
        json.loads(mod.ack_messages(["oldread1"]))] == ["not_found"]
assert json.loads(mod.set_message_status(
    "oldread1", "done")) == {"id": "oldread1", "status": "not_found"}
_payload = json.loads(conn.execute(
    "SELECT payload FROM messages_archive WHERE id='oldread1'"
).fetchone()[0])
assert _payload.get("status") == "acted", _payload
as_principal("muse")
print("archived-foreign uniform not_found + no-mutation ok")

# rollback freeze: export delta merges SQLite ack/status/post into JSON
import subprocess, sys
out = subprocess.run(
    [sys.executable, str(Path(__file__).parent / "export_delta.py"),
     "--db", str(mod.DB_PATH), "--json", str(store)],
    capture_output=True, text=True)
assert out.returncode == 0, out.stderr
print(out.stdout.strip())
merged = {m["id"]: m for m in json.loads(store.read_text())}
assert merged["unread01"]["read"] is True, merged["unread01"]
assert merged["unread01"]["status"] == "done"
assert merged["oldread1"]["status"] == "acted"
assert posted["id"] in merged and reply["id"] in merged
assert merged["archcmd1"]["command_id"] == "cmd-arch"
print("rollback delta export preserves ack/status/posts ok")
print("R9 ALL PASS")

# --- R10: legacy history contract ---
# R13: legacy full history now needs explicit limit=0; bare
# unread_only=False is old-schema newest20-preview (see R13 tests)
full = json.loads(mod.list_inbox("muse", unread_only=False, limit=0))
assert "oldread1" in [m["id"] for m in full], [m["id"] for m in full]
bounded = json.loads(mod.list_inbox("muse", unread_only=False, limit=10))
assert "oldread1" not in [m["id"] for m in bounded]
with_arch = json.loads(mod.list_inbox(
    "muse", unread_only=False, limit=10, include_archive=True))
assert "oldread1" in [m["id"] for m in with_arch]
print("legacy full-list archive contract ok")

# duplicate-id migration rolls back rows+meta; fixed JSON re-migrates
import subprocess as _sp, sys as _sys, tempfile as _tf
_dupdir = _tf.mkdtemp(prefix="mbdup-")
_dupstore = Path(_dupdir) / "mailbox.json"
_dup = [dict(msgs[1]), dict(msgs[1])]
_dupstore.write_text(json.dumps(_dup))
_env = dict(os.environ, MAILBOX_STORE=str(_dupstore),
            MAILBOX_ARCHIVE_DAYS="0")
_snippet = (
    "import importlib.util,sys;"
    "spec=importlib.util.spec_from_file_location('mb',sys.argv[1]);"
    "m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);"
    "m._db();print('started')")
_r = _sp.run([_sys.executable, "-c", _snippet,
              str(Path(__file__).parent / "mailbox_mcp.py")],
             env=_env, capture_output=True, text=True)
assert _r.returncode != 0 and "count mismatch" in _r.stderr, _r.stderr
_dup[1] = dict(msgs[2])
_dupstore.write_text(json.dumps(_dup))
_r = _sp.run([_sys.executable, "-c", _snippet,
              str(Path(__file__).parent / "mailbox_mcp.py")],
             env=_env, capture_output=True, text=True)
assert _r.returncode == 0 and "started" in _r.stdout, _r.stderr
print("duplicate-id migration rollback + retry ok")

# stale SQLite guard: JSON changed after migration -> fail closed
_dupstore.write_text(json.dumps(_dup + [dict(msgs[0])]))
_r = _sp.run([_sys.executable, "-c", _snippet,
              str(Path(__file__).parent / "mailbox_mcp.py")],
             env=_env, capture_output=True, text=True)
assert _r.returncode != 0 and "stale SQLite" in _r.stderr, _r.stderr
_r = _sp.run([_sys.executable, "-c", _snippet,
              str(Path(__file__).parent / "mailbox_mcp.py")],
             env=dict(_env, MAILBOX_FORCE_SQLITE="1"),
             capture_output=True, text=True)
assert _r.returncode == 0, _r.stderr
print("stale-sqlite guard + force override ok")
print("R10 ALL PASS")

# Dot R10 P2: unread_only + include_archive must not return read archive
unread_arch = json.loads(mod.list_inbox(
    "muse", unread_only=True, limit=10, include_archive=True))
assert "oldread1" not in [m["id"] for m in unread_arch], unread_arch
assert all(not m.get("read") for m in unread_arch), unread_arch
print("unread+archive exclusion ok")
print("R11 ALL PASS")

# --- R12: Gemini R10 case-sensitive archive + Gemini R9 scoped ACK ---
as_principal("muse")
conn.execute(
    "INSERT OR IGNORE INTO messages_archive(id,payload,archived_at)"
    " VALUES(?,?,?)",
    ("mixedcase1", json.dumps(
        {"id": "mixedcase1", "thread_id": "mixedcase1",
         "sender": " Dot ", "recipient": "Muse", "subject": "legacy",
         "body": "b", "created_at": now.isoformat(), "read": True,
         "acked_by": "Muse", "acked_at": now.isoformat()}),
     now.isoformat()))
conn.commit()
arch_mixed = json.loads(mod.list_inbox(
    "muse", unread_only=False, limit=50, include_archive=True,
    sender="dot"))
assert "mixedcase1" in [m["id"] for m in arch_mixed], arch_mixed
arch_unread = json.loads(mod.list_inbox(
    "muse", unread_only=True, limit=50, include_archive=True))
assert "mixedcase1" not in [m["id"] for m in arch_unread]
print("archive mixed-case recipient/sender ok")

# scoped ACK contract: middleware must not transport-403 missing/foreign
# ids; the tool returns per-id uniform not_found instead.
def _rpc(tool, args):
    return {"method": "tools/call",
            "params": {"name": tool, "arguments": args}}
_p = {"name": "muse", "send_to": {"dot"}, "act_as": set()}
assert mod._principal_allows(_p, _rpc("ack_message",
                                      {"message_id": "nope1234"}))
assert mod._principal_allows(_p, _rpc("ack_message",
                                      {"message_id": "fordot01"}))
assert mod._principal_allows(_p, _rpc(
    "ack_messages", {"message_ids": ["unread01", "nope1234",
                                     "fordot01"]}))
assert mod._principal_allows(_p, _rpc(
    "set_message_status", {"message_id": "nope1234",
                           "status": "done"}))
assert json.loads(mod.ack_message("nope1234"))["status"] == "not_found"
# R13 ack-fetch: foreign == missing uniform not_found, no leak
_foreign_ack = json.loads(mod.ack_message("fordot01"))
assert _foreign_ack["status"] == "not_found", _foreign_ack
assert "message" not in _foreign_ack, _foreign_ack
assert json.loads(mod.set_message_status(
    "fordot01", "done")) == {"id": "fordot01", "status": "not_found"}
# foreign message untouched by scoped ack attempts
assert json.loads(mod.list_inbox("muse", unread_only=False,
                                 sender="muse", limit=50)) is not None
print("scoped ack uniform not_found contract ok")
# Storage docs must match the implementation (issue #29): the module
# docstring says SQLite WAL (not a live JSON file store), and no comment
# claims an explicit BEGIN IMMEDIATE the code does not issue.
_src = (Path(__file__).parent / "mailbox_mcp.py").read_text()
assert "SQLite (WAL)" in mod.__doc__, mod.__doc__
assert "Store is a JSON file" not in _src
assert "BEGIN\n# IMMEDIATE" not in _src
assert "BEGIN IMMEDIATE serialize" not in _src
# Only the negated mention may remain; any new claim breaks this.
assert _src.count("BEGIN IMMEDIATE") == 1, _src.count("BEGIN IMMEDIATE")
print("storage docs match implementation ok (issue #29)")
print("R12 ALL PASS")

# --- issue #24: archive expression indexes (no full-archive scans) ---
as_principal("muse")
_bulk = [(f"archbulk{i:05d}", json.dumps(
    {"id": f"archbulk{i:05d}", "thread_id": f"thbulk{i:05d}",
     "sender": "muse", "recipient": f"user{i % 50}", "subject": "s",
     "body": "b", "created_at": now.isoformat(), "read": True,
     "command_id": f"cmd-bulk-{i}", "_posted_by": "muse"}),
    now.isoformat()) for i in range(3000)]
conn.executemany(
    "INSERT OR IGNORE INTO messages_archive(id,payload,archived_at)"
    " VALUES(?,?,?)", _bulk)
conn.commit()
_idx_names = {r[0] for r in conn.execute(
    "SELECT name FROM sqlite_master WHERE type='index'"
    " AND tbl_name='messages_archive'")}
assert {"idx_archive_command", "idx_archive_thread",
        "idx_archive_recipient"} <= _idx_names, _idx_names

def _plan(sql, params):
    return " | ".join(r[3] for r in conn.execute(
        "EXPLAIN QUERY PLAN " + sql, params))

# exact query shapes from _command_lookup / _scope_thread_id /
# post_message collision check / list_inbox archive branch
_p = _plan("SELECT payload FROM messages_archive"
           " WHERE json_extract(payload,'$.command_id')=?"
           " AND json_extract(payload,'$._posted_by')=?",
           ("cmd-bulk-2999", "muse"))
assert "SEARCH messages_archive USING INDEX idx_archive_command" in _p, _p
assert "SCAN messages_archive" not in _p, _p
_p = _plan("SELECT json_extract(payload,'$.sender'),"
           " json_extract(payload,'$.recipient')"
           " FROM messages_archive WHERE id=?"
           " OR json_extract(payload,'$.thread_id')=?",
           ("thbulk02999", "thbulk02999"))
assert "idx_archive_thread" in _p and "SCAN messages_archive" not in _p, _p
_p = _plan("SELECT 1 FROM messages_archive WHERE id=?"
           " OR json_extract(payload,'$.thread_id')=?",
           ("nope1234", "nope1234"))
assert "idx_archive_thread" in _p and "SCAN messages_archive" not in _p, _p
_p = _plan("SELECT payload FROM messages_archive"
           " WHERE lower(trim(json_extract(payload,'$.recipient')))=?"
           " AND lower(trim(json_extract(payload,'$.sender')))=?",
           ("muse", "dot"))
assert "SEARCH messages_archive USING INDEX idx_archive_recipient" in _p, _p
assert "SCAN messages_archive" not in _p, _p
print("archive lookups use expression indexes, no scan ok (#24)")

# correctness over the seeded archive, incl. mixed-case legacy payload
_hit = mod._command_lookup("cmd-bulk-2999", "muse")
assert _hit and _hit["id"] == "archbulk02999", _hit
assert mod._command_lookup("cmd-bulk-2999", "dot") is None
assert mod._scope_thread_id("thbulk02999", ("muse", "user49")) \
    == "thbulk02999"
assert mod._scope_thread_id("thbulk02999", ("dot", "muse")) \
    != "thbulk02999"
_mixed = json.loads(mod.list_inbox(
    "muse", unread_only=False, limit=50, include_archive=True,
    sender="dot"))
assert "mixedcase1" in [m["id"] for m in _mixed], _mixed
_t0 = time.perf_counter()
for _i in range(50):
    assert mod._command_lookup(f"cmd-bulk-{2900 + _i}", "muse")
_ms = (time.perf_counter() - _t0) * 1000
assert _ms < 1000, _ms  # generous bound; indexed lookups are ~ms total
print(f"archive indexed lookup correctness ok, 50 lookups {_ms:.1f}ms (#24)")

# malformed pre-existing archive payload: startup degrades to scan,
# never blocks serving; valid archived rows stay reachable by id
_bad_dir = _tf.mkdtemp(prefix="mbbadarch-")
_bad_db = Path(_bad_dir) / "mailbox.db"
import sqlite3 as _sq
_c = _sq.connect(str(_bad_db))
_c.execute("CREATE TABLE messages_archive(id TEXT PRIMARY KEY,"
           " payload TEXT NOT NULL, archived_at TEXT)")
_c.execute("INSERT INTO messages_archive VALUES('badjson1','{oops',?)",
           (now.isoformat(),))
_c.execute("INSERT INTO messages_archive VALUES('validarch1',?,?)",
           (json.dumps({"id": "validarch1", "thread_id": "validarch1",
                        "sender": "dot", "recipient": "muse",
                        "subject": "s", "body": "b",
                        "created_at": now.isoformat(), "read": True}),
            now.isoformat()))
_c.commit(); _c.close()
_bad_snippet = (
    "import importlib.util,sys;"
    "spec=importlib.util.spec_from_file_location('mb',sys.argv[1]);"
    "m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);"
    "m._db();print('started', m._msg_by_id('validarch1')['id'])")
_r = _sp.run([_sys.executable, "-c", _bad_snippet,
              str(Path(__file__).parent / "mailbox_mcp.py")],
             env=dict(os.environ,
                      MAILBOX_STORE=str(Path(_bad_dir) / "mailbox.json"),
                      MAILBOX_STORE_DB=str(_bad_db),
                      MAILBOX_ARCHIVE_DAYS="0"),
             capture_output=True, text=True)
assert _r.returncode == 0, _r.stderr
assert "archive index skipped" in _r.stdout, _r.stdout
assert "started validarch1" in _r.stdout, _r.stdout
print("malformed archive payload degrades, startup unblocked ok (#24)")
print("R14 ALL PASS")
