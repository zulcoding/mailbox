# Review & work registration standard (dot/1)

1. **Every work is registered on an issue first.** No issue = no work. Issue title `[task]/[bug]/[calibration] ...`, body per template, one fenced JSON metadata block (`format: dot/1`).
2. **Every PR links its issue** (`Closes #N`), title `fix|feat|test|refactor|docs|chore(area): ...`, body per template. PR body is a current-state snapshot, not history.
3. **Verdicts are append-only comments.** First line `OVERALL <n>/100 PASS|HOLD`, the only /100 in the comment. raw=100-12P1-6P2-2P3; caps P1=84, P2=89, CI pending/red=84; OVERALL=min(raw,cap); gate 95, max 10 rounds/PR.
4. Verdict JSON: reviewer, profile `<project>/typescript-python-mcp@<version>`, round, full head SHA, ci + ci_ref, audit anchors, findings[] (`id,p,at,case,fix,test`). New repo inherits same-stack profile, then builds its own.
5. Reconfirm = unscored comment, never upgrades HOLD. Outcome comment records comparator, delta, FP/FN, lifecycle sent/acked/applied/merged separately.
6. Extraction: raw Markdown body via API, never rendered HTML. Dedupe repo+PR+head+round. Invalid format = INVALID, never infer PASS. Historical scores are never overwritten.
7. Full spec + templates + worked example: dot-calibration/astra-github-format.md (Astra Max design, 96/100).
