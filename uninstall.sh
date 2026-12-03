#!/usr/bin/env bash
# Removes the pushguard lines (and the older ai-reviewer lines) from your shell settings.
# Leaves this folder in place.
set -euo pipefail
for RC_FILE in "${HOME}/.zshrc" "${HOME}/.bashrc"; do
  [ -f "${RC_FILE}" ] || continue
  if grep -qE "# >>> (pushguard|ai-reviewer) >>>" "${RC_FILE}"; then
    cp "${RC_FILE}" "${RC_FILE}.bak-pushguard-uninstall"
    sed -i.tmp -e '/# >>> pushguard >>>/,/# <<< pushguard <<</d' -e '/# >>> ai-reviewer >>>/,/# <<< ai-reviewer <<</d' "${RC_FILE}" && rm -f "${RC_FILE}.tmp"
    echo "Removed from ${RC_FILE}. Open a new terminal and restart VS Code."
  fi
done
echo "If you added the lines by hand, delete the SIMPLE_GIT_HOOKS_RC and pushguard / ai-review lines yourself."
