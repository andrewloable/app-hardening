#!/usr/bin/env bash
# test-setup.sh — checks how setup.sh handles the install slug (--name).
# Usage: verify/test-setup.sh        Exit 0 = every case passed.
# Runs setup.sh with HOME pointed at a temp dir, so the real home directory is never touched.
set -u
SETUP="$(cd "$(dirname "$0")/.." && pwd)/setup.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
ok=0; bad=0
res(){ if [ "$2" = 1 ]; then echo "ok   $1"; ok=$((ok+1)); else echo "not ok $1${3:+ ($3)}"; bad=$((bad+1)); fi; }

# case_ <name> <expected-exit> <slug>: installs globally for one host into a fresh fake home
# that already holds another skill, then checks the exit code and that the other skill survived.
case_(){
  local name="$1" want="$2" slug="$3" home="$T/$1" rc kept=DELETED good=0
  mkdir -p "$home/.claude/skills/other-skill"; echo keep > "$home/.claude/skills/other-skill/SKILL.md"
  HOME="$home" bash "$SETUP" --host claude --name "$slug" >/dev/null 2>&1; rc=$?
  [ -f "$home/.claude/skills/other-skill/SKILL.md" ] && kept=kept
  [ "$rc" = "$want" ] && [ "$kept" = kept ] && good=1
  res "$name" "$good" "exit $rc, other skill $kept"
}
case_ empty-name-rejected 2 ''
case_ dot-name-rejected 2 '.'
case_ dotdot-name-rejected 2 '..'
case_ sibling-path-name-rejected 2 '../skills'
case_ slash-name-rejected 2 'a/b'
case_ space-name-rejected 2 'my skill'
case_ plain-name-installs 0 'my-skill_2.0'
good=0; [ -e "$T/plain-name-installs/.claude/skills/my-skill_2.0/SKILL.md" ] && good=1
res plain-name-is-installed "$good"

# A per-project install under a custom slug must finish and point at that slug.
mkdir -p "$T/proj"
(cd "$T/proj" && HOME="$T/proj-home" bash "$SETUP" --project --copy --name custom >/dev/null 2>&1); rc=$?
good=0
[ "$rc" = 0 ] && grep -qF '.claude/skills/custom/references/' "$T/proj/.opencode/agent/custom.md" 2>/dev/null \
  && grep -qF '.claude/skills/custom/references' "$T/proj/.cursor/rules/custom.mdc" 2>/dev/null && good=1
res project-install-with-custom-name "$good" "exit $rc"

# The banner must name the version from the VERSION file.
want="version $(cat "$(dirname "$SETUP")/VERSION")"; mkdir -p "$T/ver"
out="$(cd "$T/ver" && HOME="$T/ver-home" bash "$SETUP" --project --copy 2>&1)"
good=0; case "$out" in *"$want"*) good=1;; esac
res setup-prints-version "$good" "want '$want'"

# A release bumps both files: the newest numbered changelog heading must equal VERSION.
root="$(dirname "$SETUP")"
top="$(sed -n 's/^## \[\([0-9][0-9.]*\)\].*/\1/p' "$root/CHANGELOG.md" | sed -n 1p)"
good=0; [ -n "$top" ] && [ "$top" = "$(cat "$root/VERSION")" ] && good=1
res changelog-matches-version "$good" "changelog '$top'"

echo
echo "$ok passed, $bad failed"
[ "$bad" -eq 0 ]
