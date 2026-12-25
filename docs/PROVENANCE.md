# Provenance

- `main` import commit `177dcea` is the corrected true import:
  server `mailbox_mcp.py` sha256 `ac2a1553…` (**server R13**),
  client daemon sha256 `e8f761d7…` (**client daemon R3**).
  Tag `r13-ac2a1553` points at this commit; raw file hashes
  verified against GitHub.
- Client `8fa3539c…` was the pre-R3 backup
  (`mailbox_cli.py.bak-pre-dot-8fa3539c-fix-20261225`), intentionally
  **not** imported: `e8f761d7` is the later gate-passed daemon R3
  (Dot+Gemini 100, 2026-12-25). Decision confirmed Neon High
  2026-12-25 (chat be041): keep `e8f761d7`, no second rewrite.
  Note: not every machine necessarily runs `e8f761d7` — this repo
  records the canonical source, not per-machine deployment state.
- The first import `3389515` (2026-12-25) raced in an SSE R1
  snapshot (`2a528a2e…`) under an R13 label; Rizky approved the
  history rewrite + tag move on 2026-12-25 22:07 WIB. `3389515`
  is superseded and no longer on main.
- SSE feature work lives on `feat/sse-event-stream` (**PR #3**;
  PR #1 was closed unmerged by the base rewrite, PR #2 is the
  separate file-attachments branch) on top of the true import;
  exact deploy-candidate file hashes are in the PR/review packets.
- LICENSE: MIT, Copyright (c) 2026 Rizky Zulkarnaen (owner choice
  2026-12-25).
