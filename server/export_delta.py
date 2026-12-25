#!/usr/bin/env python3
"""Rollback delta export: merge SQLite state back into the JSON store.

Freeze writes first (stop mailbox service), then run:
  export_delta.py --db /data/mailbox.db --json /data/mailbox.json
Merges every live+archived SQLite message into the JSON list by id
(SQLite wins: posts, ack/read, status created after migration are
preserved), writes atomically with fsync, prints counts only.
Then start the old JSON image. Without this step, rollback would lose
ACK/status/post state created while on SQLite (Dot R8 P1).
"""
import argparse, json, os, sqlite3, tempfile
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--json", required=True)
    args = ap.parse_args()
    json_path = Path(args.json)
    existing = []
    if json_path.exists():
        existing = json.loads(json_path.read_text())
    by_id = {m["id"]: m for m in existing}
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    merged = added = updated = 0
    for payload, body in conn.execute(
            "SELECT payload, body FROM messages ORDER BY rowid"):
        m = json.loads(payload)
        if body is not None:
            m["body"] = body
        if m["id"] in by_id:
            if by_id[m["id"]] != m:
                updated += 1
        else:
            added += 1
        by_id[m["id"]] = m
        merged += 1
    for (payload,) in conn.execute(
            "SELECT payload FROM messages_archive"):
        m = json.loads(payload)
        if m["id"] in by_id:
            if by_id[m["id"]] != m:
                updated += 1
        else:
            added += 1
        by_id[m["id"]] = m
        merged += 1
    # Preserve original JSON order, append new ids in SQLite order.
    seen = [m["id"] for m in existing]
    ordered = [by_id[i] for i in seen]
    ordered += [m for i, m in by_id.items() if i not in set(seen)]
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", dir=json_path.parent,
                prefix=json_path.name + ".", suffix=".tmp",
                delete=False) as fh:
            tmp = Path(fh.name)
            json.dump(ordered, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, json_path)
        dir_fd = os.open(json_path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    print(f"export-delta: sqlite={merged} added={added} "
          f"updated={updated} json_total={len(ordered)}")

if __name__ == "__main__":
    main()
