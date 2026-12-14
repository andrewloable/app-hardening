#!/usr/bin/env bash
# setup.sh — install the app-hardening skill for every AI agent you use.
#
#   Global (default): makes the skill available to all your projects.
#       ~/.claude/skills/app-hardening/setup.sh
#   Per-project:      vendors it into the current repo so teammates get it.
#       cd /your/project && ~/.claude/skills/app-hardening/setup.sh --project
#
# Flags:
#   --global        install for the current user (default)
#   --project       install into the current working directory (a git project)
#   --copy          copy files instead of symlinking (auto on Windows/MSYS)
#   --upgrade       git pull the skill repo, then re-wire (one-liner update)
#   --name NAME     install slug (default: app-hardening)
#   --host LIST     comma list: claude,codex,gemini,cursor,opencode (default: all)
#   -h | --help     this help
set -euo pipefail

NAME="app-hardening"; SCOPE="global"; COPY=0; UPGRADE=0; HOSTS="claude,codex,gemini,cursor,opencode"
case "$(uname -s 2>/dev/null || echo)" in MINGW*|MSYS*|CYGWIN*) COPY=1;; esac
while [ $# -gt 0 ]; do case "$1" in
  --global) SCOPE="global"; shift;;
  --project|--team) SCOPE="project"; shift;;
  --upgrade) UPGRADE=1; shift;;
  --copy) COPY=1; shift;;
  --name) NAME="$2"; shift 2;;
  --host) HOSTS="$2"; shift 2;;
  -h|--help) sed -n '2,16p' "$0"; exit 0;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done
# The slug becomes a directory that this script deletes and recreates (rm -rf below), so it must be
# one plain path segment: an empty or path-like value would aim rm -rf at the whole skills directory.
case "$NAME" in ''|.*|*[!A-Za-z0-9._-]*) echo "invalid --name '$NAME': use letters, digits, dot, dash or underscore; not empty and not starting with a dot"; exit 2;; esac
has(){ case ",$HOSTS," in *",$1,"*) return 0;; *) return 1;; esac; }

# Resolve this script's own directory (symlink-safe) = the skill repo root.
SRC="$0"; while [ -h "$SRC" ]; do d="$(cd -P "$(dirname "$SRC")" && pwd)"; SRC="$(readlink "$SRC")"; case "$SRC" in /*) ;; *) SRC="$d/$SRC";; esac; done
REPO="$(cd -P "$(dirname "$SRC")" && pwd)"

vendor(){ # vendor <src> <dest>  → always a real copy (for committed project installs)
  local s="$1" d="$2"; mkdir -p "$(dirname "$d")"; rm -rf "$d"; cp -R "$s" "$d"; rm -rf "$d/.git"
}
place(){ # place <src-dir> <dest>  → symlink (or copy); skips if already in place / self-target
  local s="$1" d="$2" srp drp
  srp="$(cd "$s" 2>/dev/null && pwd -P)"
  if [ -e "$d" ] || [ -L "$d" ]; then drp="$(cd "$d" 2>/dev/null && pwd -P || true)"; fi
  if [ -n "${drp:-}" ] && [ "$srp" = "$drp" ]; then echo "    (already in place)"; return 0; fi
  mkdir -p "$(dirname "$d")"; rm -rf "$d"
  if [ "$COPY" = 1 ]; then cp -R "$s" "$d"; rm -rf "$d/.git"; else ln -snf "$srp" "$d"; fi
}
include(){ # include <file> <line>  → append a pointer line once (idempotent)
  local f="$1" line="$2"; mkdir -p "$(dirname "$f")"; touch "$f"
  grep -qF "$line" "$f" 2>/dev/null || printf '\n%s\n' "$line" >> "$f"
}
echo "app-hardening setup — scope: $SCOPE — slug: $NAME"
echo "skill source: $REPO (version $(cat "$REPO/VERSION" 2>/dev/null || echo unknown))"; echo
[ "$UPGRADE" = 1 ] && { echo "upgrading: git -C $REPO pull --ff-only"; git -C "$REPO" pull --ff-only; echo; }

if [ "$SCOPE" = "global" ]; then
  if has claude;  then place "$REPO" "$HOME/.claude/skills/$NAME"; echo "  claude   → ~/.claude/skills/$NAME"; fi
  if has codex;   then place "$REPO" "$HOME/.codex/skills/$NAME"; echo "  codex    → ~/.codex/skills/$NAME"; fi
  if has opencode;then place "$REPO" "$HOME/.config/opencode/skill/$NAME"; echo "  opencode → ~/.config/opencode/skill/$NAME"; fi
  if has gemini;  then include "$HOME/.gemini/GEMINI.md" "@$HOME/.claude/skills/$NAME/GEMINI.md  # app-hardening skill"; echo "  gemini   → pointer added to ~/.gemini/GEMINI.md"; fi
  if has cursor;  then echo "  cursor   → global rules are settings-based; run with --project in each repo, or paste agents/cursor/app-hardening.mdc into Cursor Settings → Rules"; fi
else
  CANON=".claude/skills/$NAME"
  vendor "$REPO" "$CANON"; echo "  vendored → $CANON  (commit this)"
  REF="../../.claude/skills/$NAME/references"
  if has claude;  then echo "  claude   → $CANON (auto-discovered)"; fi
  if has codex;   then mkdir -p .agents/skills; rm -rf ".agents/skills/$NAME"
                       if [ "$COPY" = 1 ]; then cp -R "$CANON" ".agents/skills/$NAME"; else ln -snf "../../.claude/skills/$NAME" ".agents/skills/$NAME"; fi
                       include "AGENTS.md" "See ./$CANON/AGENTS.md for the app-hardening skill."; echo "  codex    → .agents/skills/$NAME + AGENTS.md pointer"; fi
  if has opencode;then mkdir -p .opencode/agent; sed "s#\`references/#\`$REF/#g" "$REPO/agents/opencode/app-hardening.md" > ".opencode/agent/$NAME.md"; echo "  opencode → .opencode/agent/$NAME.md"; fi
  if has cursor;  then mkdir -p .cursor/rules; sed "s#\.\./\.\./references#$REF#g" "$REPO/agents/cursor/app-hardening.mdc" > ".cursor/rules/$NAME.mdc"; echo "  cursor   → .cursor/rules/$NAME.mdc"; fi
  if has gemini;  then include "GEMINI.md" "@$CANON/GEMINI.md  # app-hardening skill"; echo "  gemini   → GEMINI.md pointer"; fi
  echo; echo "  next: git add .claude .agents .cursor .opencode AGENTS.md GEMINI.md && git commit -m 'add app-hardening skill'"
fi
echo; echo "done. start with: read $NAME/references/playbook.md → assess → build → verify (verify/verify.sh)."
