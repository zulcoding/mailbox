# Review & work registration standard (dot/1)

1. **Every work is registered on an issue first.** No issue = no work. Issue title `[task]/[bug]/[calibration] ...`, body per template, one fenced JSON metadata block (`format: dot/1`).
2. **Every PR links its issue** (`Closes #N`), title `fix|feat|test|refactor|docs|chore(area): ...`, body per template. PR body is a current-state snapshot, not history.
3. **Verdicts are append-only comments.** First line `OVERALL <n>/100 PASS|HOLD`, the only /100 in the comment. raw=100-12P1-6P2-2P3; caps P1=84, P2=89, CI pending/red=84; OVERALL=min(raw,cap); gate 95, max 10 rounds/PR.
4. Verdict JSON: reviewer, profile `<project>/<stack>@<version>`, round, full head SHA, ci + ci_ref, audit anchors, findings[] (`id,p,at,case,fix,test`). New repo inherits same-stack profile, then builds its own.
5. Reconfirm = unscored comment, never upgrades HOLD. Outcome comment records comparator, delta, FP/FN, lifecycle sent/acked/applied/merged separately.
6. Extraction: raw Markdown body via API, never rendered HTML. Dedupe repo+PR+head+round. Invalid format = INVALID, never infer PASS. Historical scores are never overwritten.
7. This file is the self-contained contract for this repo (schema + examples below); canonical design record is maintained by the project owner (Astra Max design, 96/100) and is not required to produce a valid verdict.

## Verdict JSON contract (self-contained, dot/1 v2026-12-31)

Required fields, types strict (unknown fields allowed, missing/wrong type = INVALID, never infer PASS):

| Field | Type | Rule |
|---|---|---|
| format | string | exactly `dot/1` |
| kind | string | exactly `verdict` |
| reviewer | string | non-empty, e.g. `dot` |
| profile | string | `<project>/<stack>@<version>` |
| round | integer | >=1, increments per re-review of same PR |
| head | string | full 40-char commit SHA reviewed |
| ci | string | `pass` \| `fail` \| `pending` \| `missing` |
| ci_ref | array of positive integer run IDs, or null | ci=pass/fail: NON-EMPTY array, every ID a positive integer (empty list, 0, negative, non-integer = INVALID); ci=pending/missing: null |
| audit | array of string | NON-EMPTY; anchors actually checked. PASS additionally requires at least one audit entry naming the exact-head CI evidence (run ID or CI check result at `head`) — empty audit or PASS without CI anchor = INVALID |
| findings | array of object | each `{id,p,at,case,fix,test}` all strings, p in `P1\|P2\|P3`; empty array = no findings |

Score: raw = 100-12*P1-6*P2-2*P3; cap = 84 if any P1 or ci != pass, else 89 if any P2, else 100; OVERALL = min(raw, cap); PASS iff OVERALL >= 95. First line `OVERALL <n>/100 PASS|HOLD` is the only `/100` in the comment.

Example (valid, PASS):
```json
{"format":"dot/1","kind":"verdict","reviewer":"dot","profile":"example/typescript@v2026-12-31","round":1,"head":"0123456789abcdef0123456789abcdef01234567","ci":"pass","ci_ref":[123456789],"audit":["diff read at exact head","CI green"],"findings":[]}
```

Malformed examples (INVALID, not HOLD-with-score): missing `head`; `ci:"pass"` with `ci_ref:null` or `ci_ref:[]` or `ci_ref:[0]`; PASS with `audit:[]` or no exact-head CI anchor in audit; a second `/100` in prose. Schema validity (this contract) is distinct from verification: a schema-valid verdict still requires the reviewer/consumer to verify the cited CI run actually ran at `head` and passed — an unverifiable citation cannot support PASS.

## CI sequence, same head (append-only)

1. Review before CI completes: verdict round N, ci=pending, cap 84, HOLD — even if source is clean.
2. CI completes on the SAME head: post a NEW verdict round N+1 with ci=pass/fail + ci_ref; never edit round N. History stays; latest round at exact head decides.
3. Head moves: all prior rounds are stale for merge; new round at new head required.
