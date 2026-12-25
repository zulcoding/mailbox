# Provenance

Verified 2026-12-25 (Dot review 8466 / 91c94a87):

- Import commit `3389515` ("Import mailbox server R13 (ac2a1553)…")
  does **not** contain the R13 server. `server/mailbox_mcp.py` at that
  commit hashes to `2a528a2e…`, which already contains the SSE R1
  event-stream code raced in from concurrent edits. The live R13
  server is `ac2a1553…` and is not in this repo's history.
- Tag `r13-ac2a1553` points at `3389515` and is therefore misleading:
  it does not identify the ac2a1553 server source.
- History/tag repair (rewrite, force-push, tag move/delete) is on
  HOLD until the owner (Rizky) chooses a repair path. Do not rewrite
  main or move the tag without that decision.
- Branch `feat/sse-event-stream` (PR #1) carries the SSE auth-compat
  fix on top of the import; exact deploy-candidate file hashes are
  recorded in the PR and review packets, not inferred from tags.
- LICENSE: not yet chosen by the owner. Options to decide between
  (no default assumed): MIT, Apache-2.0, AGPL-3.0, or no license
  (all rights reserved). Until chosen, treat reuse rights as
  ungranted.
