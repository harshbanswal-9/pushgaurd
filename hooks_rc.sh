# pushguard: sourced by simple-git-hooks before every hook it runs (via SIMPLE_GIT_HOOKS_RC).
# Only acts on pre-push. The repo's own pre-push checks run after this.
# Skip once with:  PUSHGUARD_SKIP=1 git push     Turn off/on:  pushguard off / pushguard on
case "$(basename "$0")" in
  pre-push)
    # PUSHGUARD_NESTED is set when pushguard itself pushes the fixed branch.
    if [ "${PUSHGUARD_SKIP:-${AI_REVIEW_SKIP:-0}}" != "1" ] && [ "${PUSHGUARD_NESTED:-${AI_REVIEW_NESTED:-0}}" != "1" ]; then
      /usr/bin/env python3 "${PUSHGUARD_HOME:-${AI_REVIEWER_HOME:-$(dirname "$SIMPLE_GIT_HOOKS_RC")}}/pushguard.py" hook "$@" || exit 1
    fi
    ;;
esac
