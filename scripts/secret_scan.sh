#!/usr/bin/env bash
# Bounded secret-pattern scan. Quiet by construction: grep -q never prints
# matching lines, so an accidental credential in a PR is never echoed into
# CI logs by the guard itself. Exit codes are explicit and fail closed:
#   grep 0 (match)      -> reject, exit 1, no match content printed
#   grep 1 (no match)   -> pass, exit 0
#   grep >=2 (error)    -> fail closed, exit with grep's code (>=2)
# Usage: secret_scan.sh [path ...]   (default: .)
set -u
pattern='(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[bap]-[A-Za-z0-9-]{10,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|whsec_[A-Za-z0-9+/=]{24,})'
if [ "$#" -eq 0 ]; then
  set -- .
fi
# -r (not -R): do not follow symlinked dirs out of the tree.
grep -rIqE "$pattern" --exclude-dir=.git -- "$@" 2>/dev/null
rc=$?
case "$rc" in
  0)
    echo "possible secret pattern found (content withheld)"
    exit 1
    ;;
  1)
    echo "secret scan clean"
    exit 0
    ;;
  *)
    echo "secret scanner error (grep exit $rc); failing closed"
    exit "$rc"
    ;;
esac
