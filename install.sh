#!/usr/bin/env bash
# Installs pushguard for the current user. Safe to run again.
#   ./install.sh            add the hook setting and the pushguard command
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RC_FILE="${HOME}/.zshrc"
[ -n "${BASH_VERSION:-}" ] && [ "$(basename "${SHELL:-}")" = "bash" ] && RC_FILE="${HOME}/.bashrc"
MARK="# >>> pushguard >>>"
OLD_MARK="# >>> ai-reviewer >>>"

echo "pushguard folder: ${HERE}"

# 1. Requirements
command -v python3 >/dev/null || { echo "Python 3 is missing. Install it, then run this again."; exit 1; }
CLAUDE="$(command -v claude || true)"
[ -z "${CLAUDE}" ] && [ -x "${HOME}/.local/bin/claude" ] && CLAUDE="${HOME}/.local/bin/claude"
if [ -z "${CLAUDE}" ]; then
  echo "Claude Code is not installed. Install it from https://claude.com/claude-code, sign in, then run this again."
  exit 1
fi
echo "Claude Code: ${CLAUDE} ($("${CLAUDE}" --version 2>/dev/null || echo unknown version))"

# 2. Shell settings (added once, with a backup)
if grep -q "${MARK}" "${RC_FILE}" 2>/dev/null; then
  echo "Already set up in ${RC_FILE}."
elif grep -q "${OLD_MARK}" "${RC_FILE}" 2>/dev/null; then
  echo "An older ai-reviewer setup is in ${RC_FILE}. Run ./uninstall.sh, then ./install.sh again."
else
  [ -f "${RC_FILE}" ] && cp "${RC_FILE}" "${RC_FILE}.bak-pushguard"
  cat >> "${RC_FILE}" <<EOF

${MARK}
export PUSHGUARD_HOME="${HERE}"
export SIMPLE_GIT_HOOKS_RC="${HERE}/hooks_rc.sh"
alias pushguard='python3 "${HERE}/pushguard.py"'
# <<< pushguard <<<
EOF
  echo "Added the hook setting and the pushguard command to ${RC_FILE} (backup: ${RC_FILE}.bak-pushguard)."
fi

# 3. Optional scanners
missing=()
for t in gitleaks semgrep bandit; do command -v "$t" >/dev/null || missing+=("$t"); done
if [ ${#missing[@]} -gt 0 ]; then
  echo "Optional security scanners not installed: ${missing[*]}"
  echo "  Install with: brew install ${missing[*]}   (the review runs without them)"
fi

echo
echo "Done. Open a new terminal and restart VS Code."
echo "  Repos it reviews: enabled_repos in ${HERE}/config.json (\"*\" = every repo)."
echo "  Repos using simple-git-hooks are covered now. For any other repo, run inside it:  pushguard install-hook"
echo "  Try it without pushing:  pushguard     Turn off / on:  pushguard off / pushguard on"
