#!/usr/bin/env bash
# Removes pushguard's global hook and shell lines. Leaves this folder in place.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "$(git config --global --get core.hooksPath || true)" = "${HERE}/hooks" ]; then
  git config --global --unset core.hooksPath
  echo "Removed the global hook. Each repo's own hooks work as before."
fi
for RC_FILE in "${HOME}/.zshrc" "${HOME}/.bashrc"; do
  [ -f "${RC_FILE}" ] || continue
  if grep -qE "# >>> (pushguard|ai-reviewer) >>>" "${RC_FILE}"; then
    cp "${RC_FILE}" "${RC_FILE}.bak-pushguard-uninstall"
    sed -i.tmp -e '/# >>> pushguard >>>/,/# <<< pushguard <<</d' -e '/# >>> ai-reviewer >>>/,/# <<< ai-reviewer <<</d' "${RC_FILE}" && rm -f "${RC_FILE}.tmp"
    echo "Removed the pushguard command from ${RC_FILE}. Open a new terminal."
  fi
done
