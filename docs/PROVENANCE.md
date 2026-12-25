# Provenance

- `main` import commit `177dcea` is the corrected true import:
  server `mailbox_mcp.py` sha256
  `ac2a1553a9c8f657f999fdbbe7938b8022067de9237fdeb4e0a57b23abc7e3d0`
  (**server R13**), client daemon sha256
  `e8f761d7b4c62b89e8c47fc3c4f73bbddf1f7d7e8ec278cada3ad7ae1e9be237`
  (**client daemon R3**).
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
- SSE feature work (**PR #3**, head
  `4851a11f5a91300a9912f5d527f93b4e5ea52292`) **merged** to main
  2026-12-25 as `e21cb463b230e8ea023a4f94c0d6adf98fb4c5ca`
  (Dot+Gemini 100/100 gate95, exact-head CI green). Merged is not
  deployed: live deploy/restart remains a separate owner gate.
  File sha256 at that merge: server `mailbox_mcp.py`
  `4a0e323b96bbae6de7fe5b4aa47ef91dc6f6a6738a482063563e2ff71c986129`,
  client `mailbox_cli.py`
  `9f131e1aeda60b079df954c05e2a19da851d9d0e25c77f8be858e407d082b8a6`.
  PR #1 was closed unmerged by the base rewrite; PR #2
  (file-attachments) was closed by the rewrite and must be
  re-based fresh on merged main before any merge consideration.
- LICENSE: MIT, Copyright (c) 2026 Rizky Zulkarnaen (owner choice
  2026-12-25).
