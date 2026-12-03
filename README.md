# pushguard

Reviews every `git push` before it reaches GitHub, using your Claude Code login (no API
key). Works in any git repo; set which ones in `config.json` → `enabled_repos`.
Every repo also gets the CSync checks (`csync.repos`, default all); checks that need a
specific layout (backend/alembic, keyboards.json) skip themselves where it is missing.

Each push goes through three phases: CSync checks (the same checks as
the CSync pre-push prompt, so you no longer run that separately), then a code review
(scanners, Claude review, a verify pass), fixing and committing what is confirmed after each
phase, then the push and a CodeRabbit watch. Each phase ends with a table:

| S.No. | Issue | Severity | Need to fix | Resolved |
|---|---|---|---|---|
| 1 | `app/users.py:5` SQL injection in get_user | critical | yes | Yes: get_user now uses a bound parameter |

It is a git hook, not a Claude Code skill. It uses your Claude Code login: no API key.

## Install (each teammate, once)

Needs: Claude Code installed and signed in, and Python 3. Optional: `gh` (CodeRabbit watch,
main's CSync status), `uv` (CSync import check), `brew install gitleaks`.

```sh
git clone https://github.com/harshbanswal-9/pushguard.git ~/pushguard
cd ~/pushguard
./install.sh
```

Repos that use simple-git-hooks (after `pnpm install`) are covered at once.
For any other repo, run `pushguard install-hook` inside it (it keeps the repo's own
pre-push hook running after the review). Then add the repo name, or `"*"`, to
`enabled_repos`. Update later with `git pull`.

Then open a new terminal and restart VS Code. `./uninstall.sh` removes it.
Optional scanners: `brew install gitleaks semgrep bandit` (skipped when missing).

## Use

| Command | What it does |
|---|---|
| `git push` | Reviews only what this push adds, offers fixes, then runs the repo's checks |
| `PUSHGUARD_SKIP=1 git push` | Skip the AI review once (the repo's checks still run) |
| `pushguard` | Review unpushed commits now, without pushing |
| `pushguard --full` | Review the whole branch against `origin/main` |
| `pushguard --fix` | Review and fix confirmed issues without asking |
| `pushguard --csync` | Only the CSync checks: about 2 s, no Claude, no tokens (pattern hits unconfirmed) |
| `pushguard off` / `pushguard on` | Turn the reviewer off or back on (no reinstall) |
| `pushguard status` | Show whether it is on and the main settings |
| `pushguard report` | List this branch's reports and open the newest |
| `pushguard install-hook` / `uninstall-hook` | Add or remove the hook in a repo without simple-git-hooks |

When it fixes something, it commits the fixes as `fix: address pre-push review findings`
(only the files it changed) and pushes your branch with that commit itself. Git then
prints "failed to push some refs" for the original push: ignore it, the fixed branch is
on GitHub. It does not commit or push when the repo's checks fail after fixing, or when a
blocking issue could not be fixed (for example two migration heads or a leaked secret);
then the fixes stay in your working tree and the push stops.

## Flow

```
git push
  → .git/hooks/pre-push (simple-git-hooks) sources $SIMPLE_GIT_HOOKS_RC
  → hooks_rc.sh → pushguard.py hook        (skipped if `pushguard off` or PUSHGUARD_SKIP=1)
      range: only commits GitHub does not have; whole branch on the first push or after a rebase

  Phase 1 · CSync pre-push checks
      check   pattern sweep, keyboard shortcuts, migration heads, app + migrations import
              on a throwaway database, state_schema.json, app.config, main's CSync result
      verify  Claude reads each pattern hit in context: real CSync risk or not?
      fix     Claude fixes the confirmed ones → verify.sh --changed
              → commit "fix: clear CSync pre-push findings"
      check   CSync checks run again on the fixed code
      gate    a certain CSync failure that could not be fixed → "Push anyway?"

  Phase 2 · code review
      scan    gitleaks · semgrep · bandit (whichever are installed)
      review  Claude, read-only tools, rules: .coderabbit.yaml + rules/csync_checks.md
      verify  second Claude pass: valid? need to fix? severity right?
      fix     Claude fixes the "need to fix = yes" ones → verify.sh --changed
              → commit "fix: address pre-push review findings"
      gate    a critical bug or secret that could not be fixed → "Push anyway?"

  Phase 3 · push
      nothing fixed → git carries on with your push
      fixes committed → the reviewer pushes your branch with the fix commits
                        (git then prints "failed to push some refs" for the original push: ignore it)
      CodeRabbit watch (background): when CodeRabbit reviews the pushed commit you get a
      macOS notification with the count by severity, and a table in reports/…/<sha>.coderabbit.md

  → scripts/check_naming.sh branch && scripts/verify.sh   (ruff, mypy, eslint, tsc)
```

Each phase prints the table (S.No. · Issue · Severity · Need to fix · Resolved) and saves it
under `reports/<repo>/<branch>/`.

## Where the reports are

- **Terminal:** every phase prints its table (S.No. · Issue · Severity · Need to fix · Resolved).
- **Files:** `reports/<repo>/<branch>/` inside this folder:
  `<sha>.csync.md` (CSync phase), `<sha>.md` (code review, with details and the verify
  reason for each issue), `<sha>.coderabbit.md` (CodeRabbit's comments, when it reviews).
  `pushguard report` opens the newest. Reports stay on your laptop (gitignored).
- **GitHub:** each fix commit's message lists what it fixed, so the PR shows it too.

## Settings (`config.json`)

Put your own changes in `config.local.json` (same keys, gitignored) so `git pull` never
conflicts with them. Project-specific checklists can live in `rules/local/` (also gitignored).


| Key | Default | Meaning |
|---|---|---|
| `enabled_repos` | `["*"]` | Repos the hook acts in (`"*"` = all); others are untouched |
| `default_branch` | `origin/main` | What a branch is compared with |
| `rules_files` | `.coderabbit.yaml` | Repo rules given to the review |
| `extra_rules_files` | `rules/csync_checks.md` | The CSync checklist given to the review (point it at your project's own checklist) |
| `exclude` | `[]` | Extra paths to skip (on top of `.coderabbit.yaml` path_filters) |
| `max_diff_chars` | `120000` | Diff size sent inline; bigger files are read with tools |
| `claude.model` | `null` | Your Claude Code default model |
| `claude.effort` | `high` | Review depth; `medium` is cheaper |
| `claude.verify_effort` | `medium` | Depth of the verify pass |
| `claude.max_budget_usd` | `3` | Hard cap for one Claude call |
| `claude.timeout_seconds` | `600` | Per Claude call |
| `review_passes` | `2` | Parallel review passes (logic+data+security, contracts+frontend+performance+docs); `1` is cheaper |
| `verify` | `true` | Run the verify pass |
| `fix.mode` | `auto` | `auto` fixes without asking, `ask` asks first, `off` never fixes |
| `fix.after_fix` | `commit_and_push` | `stop` leaves the fixes uncommitted for you to check, and stops the push |
| `fix.post_fix_command` | `./scripts/verify.sh --changed` | Must pass before fixes are committed |
| `scanners.gitleaks/semgrep/bandit` | `true` | Run each if installed |
| `block_on` | `["critical"]` | Review severities that ask "Push anyway?" when unfixed |
| `block_on_secrets` | `true` | A gitleaks hit asks "Push anyway?" (secrets are never auto-fixed) |
| `block_on_csync` | `false` | The review's own CSync opinions are advisory |
| `fail_open` | `true` | If the reviewer itself errors, the push still goes ahead |
| `csync.repos` | `["*"]` | Repos that get Phase 1 (CSync) and the CSync rules (`"*"` = all) |
| `csync.enabled` | `true` | Run Phase 1 |
| `csync.block` | `false` | Certain CSync failures always ask; `true` makes confirmed pattern hits ask too |
| `csync.main_status` | `true` | Show main's latest CSync result (needs `gh`) |
| `csync.import_check` | `true` | Import the app and migrate a throwaway database (needs `uv`; skipped if backend is dirty) |
| `csync.extra_patterns` | `[]` | Project patterns for the sweep, e.g. `{"check": "hardcoded_names", "regex": "\\bTICKET-[0-9]+\\b"}` |
| `csync.extra_known_strings` | `[]` | Strings that failed your real CSync runs; searched across the whole repo (warning only) |
| `csync.max_candidates` | `40` | Pattern hits checked per push |
| `csync.protected_paths` | scripts, start.sh, .github, CODEOWNERS, runtime_config.py | Never auto-fixed; reported instead |
| `coderabbit_watch.enabled` | `true` | Notify when CodeRabbit reviews the pushed commit (needs `gh` and an open PR) |
| `coderabbit_watch.timeout_minutes` | `30` | Stop waiting after this |

## Measured (replays on 2026-12-03)

Measured on past pull requests of one private project. Each replay runs the reviewer on the exact commit CodeRabbit first reviewed, then a separate
Claude call matches its findings to CodeRabbit's first-round comments (same defect only).

| | First version | Tuned (now) |
|---|---|---|
| 12 PRs used while tuning | 14 of 120 (12%); Major 7 of 33 (21%) | 49 of 120 (41%); Major 17 of 33 (52%) |
| 6 PRs never seen while tuning | 7 of 69 (10%); Major 3 of 18 (17%) | 15 of 69 (22%); Major 8 of 18 (44%) |
| Same 6, tuned with `review_passes: 1` | | 10 of 69 (14%); Major 6 of 18 (33%); $2.03, ~4 min |
| Cost per full PR, list price | $1.21 to $1.36 | $3.07 to $3.93 |
| Time per full PR | ~2.5 min | ~4.5 to 5 min |

The unseen PRs are the fair test. The tuned reviewer catches about half the Majors and one
in seven Minors that CodeRabbit raises first, so it is a strong fallback when CodeRabbit is
rate limited, not an equal. `review_passes: 1` costs about half but caught a third fewer
on the unseen PRs, so the default stays at 2.

CSync step (12 commits): flagged 1 of the 4 real CSync failures; false alarm on 5 of the 8
that passed, all from wording patterns. That is why pattern hits only warn by default.
