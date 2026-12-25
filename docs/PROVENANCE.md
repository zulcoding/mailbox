# Provenance

- `main` import commit `177dcea` is the corrected true import:
  server `mailbox_mcp.py` sha256 `ac2a1553…` (R13 live), client
  daemon sha256 `e8f761d7…` (daemon R3; `8fa3539c…` was the pre-R3
  backup, superseded). Tag `r13-ac2a1553` points at this commit.
- The first import `3389515` (2026-12-25) raced in an SSE R1
  snapshot (`2a528a2e…`) under an R13 label; Rizky approved the
  history rewrite + tag move on 2026-12-25 22:07 WIB. `3389515`
  is superseded and no longer on main.
- SSE feature work lives on `feat/sse-event-stream` (PR #1) on top
  of the true import; exact deploy-candidate file hashes are in
  the PR/review packets.
- LICENSE: MIT, Copyright (c) 2026 Rizky Zulkarnaen (owner choice
  2026-12-25).
