#!/usr/bin/env bash
# Installs pushguard for the current user, for every git repo. Safe to run again.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RC_FILE="${HOME}/.zshrc"
[ "$(basename "${SHELL:-}")" = "bash" ] && RC_FILE="${HOME}/.bashrc"
MARK="# >>> pushguard >>>"

echo "pushguard folder: ${HERE}"

# 1. Requirements
command -v git >/dev/null || { echo "git is missing."; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is missing. Install it, then run this again."; exit 1; }
CLAUDE="$(command -v claude || true)"
[ -z "${CLAUDE}" ] && [ -x "${HOME}/.local/bin/claude" ] && CLAUDE="${HOME}/.local/bin/claude"
if [ -z "${CLAUDE}" ]; then
  echo "Claude Code is not installed. Install it from https://claude.com/claude-code, sign in, then run this again."
  exit 1
fi
echo "Claude Code: ${CLAUDE} ($("${CLAUDE}" --version 2>/dev/null || echo unknown version))"

# 2. One global hook for every repo. Each repo's own hooks still run after it.
chmod +x "${HERE}/hooks/_dispatch"
CURRENT="$(git config --global --get core.hooksPath || true)"
if [ -z "${CURRENT}" ] || [ "${CURRENT}" = "${HERE}/hooks" ]; then
  git config --global core.hooksPath "${HERE}/hooks"
  echo "Hook installed for every repo (git config --global core.hooksPath ${HERE}/hooks)."
else
  echo "You already have a global hooks folder (${CURRENT}), so pushguard did not replace it."
  echo "  Either add this line to ${CURRENT}/pre-push:"
  echo "    /usr/bin/env python3 \"${HERE}/pushguard.py\" hook \"\$@\" || exit 1"
  echo "  or run 'pushguard install-hook' inside each repo you want reviewed."
fi

# 3. The pushguard command (replaces an older pushguard or ai-reviewer block)
if [ -f "${RC_FILE}" ] && grep -qE "# >>> (pushguard|ai-reviewer) >>>" "${RC_FILE}"; then
  cp "${RC_FILE}" "${RC_FILE}.bak-pushguard"
  sed -i.tmp -e '/# >>> pushguard >>>/,/# <<< pushguard <<</d' -e '/# >>> ai-reviewer >>>/,/# <<< ai-reviewer <<</d' "${RC_FILE}"
  rm -f "${RC_FILE}.tmp"
fi
cat >> "${RC_FILE}" <<EOT

${MARK}
export PUSHGUARD_HOME="${HERE}"
alias pushguard='python3 "${HERE}/pushguard.py"'
# <<< pushguard <<<
EOT
echo "Added the pushguard command to ${RC_FILE}."

# 4. Optional scanners
missing=()
for t in gitleaks semgrep bandit; do command -v "$t" >/dev/null || missing+=("$t"); done
if [ ${#missing[@]} -gt 0 ]; then
  echo "Optional security scanners not installed: ${missing[*]} (install with: brew install ${missing[*]})"
fi

echo
echo "Done. Open a new terminal and restart VS Code. Every git push is now reviewed."
echo "  Try it without pushing:  pushguard        Turn off / on:  pushguard off / pushguard on"
echo "  Skip once:  PUSHGUARD_SKIP=1 git push    Remove:  ./uninstall.sh"
