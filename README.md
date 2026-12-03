# pushguard

A git pre-push hook that checks and reviews your code before it reaches GitHub. It runs on
your Claude Code login, so no API key is needed.

Each push goes through three phases:

1. **CSync checks.** Finds content and start-up problems that would fail a CSync run.
2. **Code review.** Runs scanners, a Claude review and a verify pass.
3. **Push.** By default pushguard commits its fixes and leaves the push to you.

Phases 1 and 2 fix and commit what they confirm. Every phase ends with a table:

| S.No. | Issue | Severity | Need to fix | Resolved |
|---|---|---|---|---|
| 1 | `app/users.py:5` SQL injection in get_user | critical | yes | Yes: now uses a bound parameter |

## Install (once per person)

You need Claude Code (installed and signed in) and Python 3. Optional tools:

- `gh`: needed for the CodeRabbit watch and for main's CSync status
- `uv`: needed for the CSync import check
- `brew install gitleaks semgrep bandit`: scanners (skipped when missing)

```sh
git clone https://github.com/harshbanswal-9/pushguard.git ~/pushguard
cd ~/pushguard && ./install.sh
```

Open a new terminal and restart VS Code. Repos that use simple-git-hooks are covered
straight away. For any other repo, run `pushguard install-hook` inside it; the repo's own
pre-push hook still runs after the review. `git pull` updates pushguard and
`./uninstall.sh` removes it.

## Use

| Command | What it does |
|---|---|
| `git push` | Runs the three phases on what this push adds |
| `PUSHGUARD_SKIP=1 git push` | Skips pushguard once (the repo's own checks still run) |
| `pushguard` | Reviews unpushed commits now, without pushing |
| `pushguard --full` | Reviews the whole branch against `origin/main` |
| `pushguard --fix` | Reviews and fixes without asking |
| `pushguard --csync` | Runs only the CSync checks: ~2 s, no Claude calls, so no cost |
| `pushguard off` / `on` | Turns pushguard off or back on |
| `pushguard status` | Shows whether it is on, plus the main settings |
| `pushguard report` | Opens this branch's newest report |
| `pushguard install-hook` / `uninstall-hook` | Adds or removes the hook in a repo without simple-git-hooks |

## What a push does

**Before the review.** pushguard looks only at commits GitHub does not have yet. On the
first push of a branch, or after a rebase, it reviews the whole branch.

**Phase 1: CSync checks**

1. Check: wording and name patterns, keyboard shortcuts, migration heads, and an import of
   the app and its migrations on a throwaway database. Also `state_schema.json`,
   `app.config`, and main's latest CSync result.
2. Verify: Claude reads each pattern hit in context and decides whether it is a real risk.
3. Fix: Claude fixes the confirmed hits. `fix.post_fix_command` runs, then the fixes are
   committed as `fix: clear CSync pre-push findings`.
4. Check again on the fixed code. If a certain failure is still there, pushguard asks
   "Push anyway?"

**Phase 2: Code review**

1. Scan with gitleaks, semgrep and bandit (whichever are installed).
2. Review: Claude reads the change against `.coderabbit.yaml`, `AGENTS.md`, the CSync
   checklist and a question list for each kind of file (frontend, backend, docs). Pushes
   over 30 files are split into up to 4 groups, so each pass looks at fewer files.
3. Verify: a second Claude pass asks of each finding: is it real, does it need fixing, is
   the severity right?
4. Fix the confirmed ones, run `fix.post_fix_command`, and commit as
   `fix: address pre-push review findings`.
5. If a critical bug or a secret is left unfixed, pushguard asks "Push anyway?"

**Phase 3: Push** (set by `push.mode`)

- **Nothing was fixed:** git carries on with your push.
- **Fixes committed, `manual` (default):** pushguard stops the push. Check the fix
  commits with `git show`, then run `git push` yourself. Commits that were already reviewed
  are not reviewed again, so that push costs nothing. Git prints "failed to push": that is
  pushguard stopping the push on purpose.
- **Fixes committed, `auto`:** pushguard pushes your branch with the fix commits itself.
  Git then prints "failed to push" for the original push, which you can ignore.

After the push, a background watch waits for CodeRabbit to review the pushed commit. You
then get a macOS notification and `reports/…/<sha>.coderabbit.md`.

pushguard never commits fixes when `fix.post_fix_command` fails, or when a blocking issue
could not be fixed (two migration heads, say, or a leaked secret). The fixes then stay in
your working tree and the push stops.

When pushguard finishes, the repo's own pre-push checks run as usual.

## Reports

- **Terminal:** each phase prints its table.
- **Files:** saved under `reports/<repo>/<branch>/` in this folder, and gitignored, so they
  stay on your laptop:
  - `<sha>.csync.md`: the CSync phase
  - `<sha>.md`: the code review, with the verify reason for each finding
  - `<sha>.coderabbit.md`: CodeRabbit's comments, once it has reviewed

  `pushguard report` opens the newest.
- **GitHub:** the message of each fix commit lists what it fixed.

## Settings

Defaults live in `config.json`. Put your own changes in `config.local.json` (same keys,
gitignored), so `git pull` never conflicts with them. Keep project checklists in
`rules/local/`, which is also gitignored.

| Key | Default | Meaning |
|---|---|---|
| `enabled_repos` | `["*"]` | Repos pushguard runs in (`"*"` means all) |
| `push.mode` | `manual` | `manual`: commit the fixes, then you push. `auto`: pushguard pushes them |
| `fix.mode` | `auto` | `auto` fixes without asking, `ask` asks first, `off` never fixes |
| `fix.after_fix` | `commit` | `stop`: leave the fixes uncommitted for you to check |
| `fix.post_fix_command` | `./scripts/verify.sh --changed` | Must pass before fixes are committed |
| `review_passes` | `2` | Parallel review passes; `1` costs about half |
| `review.max_files_per_pass` | `30` | Bigger pushes are split into groups of files by kind (frontend, backend, docs), one pass each |
| `review.max_passes` / `parallel` | `4` / `4` | Most passes per push, and how many run at once |
| `review.repo_docs` | `AGENTS.md`, `CLAUDE.md` | Repo convention files given to the review (up to `repo_docs_max_chars`) |
| `review.repo_docs_drop_sections` | Commands, Git Workflow, Validation, … | `## ` sections of those files left out (workflow, not code rules) |
| `review.single_pass_under_lines` | `200` | Pushes smaller than this get one review pass instead of `review_passes` |
| `review.areas.<area>.globs` | by file extension | Which files count as frontend, backend or docs |
| `review.areas.<area>.rules_files` | `[]` | Your project's own defect patterns for that kind of file (put them in `rules/local/`) |
| `verify` | `true` | Run the verify pass |
| `block_on` | `["critical"]` | Review severities that ask "Push anyway?" when unfixed |
| `block_on_secrets` | `true` | A gitleaks hit asks "Push anyway?" (secrets are never auto-fixed) |
| `block_on_csync` | `false` | Treat the review's own CSync opinions as advisory |
| `fail_open` | `true` | If pushguard itself errors, the push still goes ahead |
| `default_branch` | `origin/main` | What a branch is compared with |
| `rules_files` | `.coderabbit.yaml` | Repo rules given to the review |
| `extra_rules_files` | `rules/csync_checks.md` | The CSync checklist given to the review |
| `exclude` | `[]` | Extra paths to skip, on top of `.coderabbit.yaml` path_filters |
| `max_diff_chars` | `120000` | Size of diff sent inline; bigger files are read with tools |
| `claude.model` | `null` | `null` uses your Claude Code default |
| `claude.effort` / `verify_effort` | `high` / `medium` | Depth of the review and of the verify pass |
| `claude.max_budget_usd` | `3` | Cost cap for each Claude call |
| `claude.timeout_seconds` | `600` | Time limit for each Claude call |
| `scanners.gitleaks/semgrep/bandit` | `true` | Run each one when installed |
| `csync.repos` | `["*"]` | Repos that get Phase 1 |
| `csync.enabled` | `true` | Run Phase 1 |
| `csync.block` | `false` | Certain CSync failures always ask; `true` makes confirmed pattern hits ask too |
| `csync.main_status` | `true` | Show main's latest CSync result (needs `gh`) |
| `csync.import_check` | `true` | Import the app on a throwaway database (needs `uv`) |
| `csync.extra_patterns` | `[]` | Your project's patterns, e.g. `{"check": "hardcoded_names", "regex": "\\bTICKET-[0-9]+\\b"}` |
| `csync.extra_known_strings` | `[]` | Strings that failed real CSync runs, searched across the whole repo (warning only) |
| `csync.max_candidates` | `40` | Most pattern hits checked per push |
| `csync.protected_paths` | `scripts/*`, `docker/start.sh`, `.github/*`, `CODEOWNERS` | Never auto-fixed, only reported |
| `coderabbit_watch.enabled` | `true` | Notify when CodeRabbit reviews the pushed commit (needs `gh` and an open PR) |
| `coderabbit_watch.timeout_minutes` | `30` | Stop waiting after this |

Checks that need a particular layout (a backend with alembic, or `keyboards.json`) skip
themselves in repos without it.

## Measured

Replayed on past pull requests from one private project (2026-12-03). For each PR,
pushguard reviewed the commit CodeRabbit first reviewed. A separate Claude call then
matched its findings to CodeRabbit's first-round comments, counting only matches on the
same defect.

**6 PRs that were not used for tuning** (the fair test):

| | Found | Majors found | Cost per PR | Time per PR |
|---|---|---|---|---|
| First version | 7 of 69 (10%) | 3 of 18 (17%) | $1.21 to $1.36 | ~2.5 min |
| Now, `review_passes: 2` | 15 of 69 (22%) | 8 of 18 (44%) | $3.07 to $3.93 | 4.5 to 5 min |
| Now, `review_passes: 1` | 10 of 69 (14%) | 6 of 18 (33%) | ~$2.03 | ~4 min |

On the 12 PRs used for tuning, it went from 14 to 49 of 120 (Majors: 7 to 17 of 33).

**Round 2: learned patterns** (6 new PRs, none seen before). The review now also gets a
question list per kind of file, the repo's `AGENTS.md`, and splits big pushes into groups.
Projects can add defect patterns learned from their own review history
(`review.areas.<area>.rules_files`).

| | Found | Majors found | Minors found | Cost per PR | Time per PR |
|---|---|---|---|---|---|
| Before (round 1 version) | 23 of 58 (40%) | 8 of 17 (47%) | 15 of 41 (37%) | $4.17 | 5.0 min |
| Up to 8 groups per push | 23 of 58 (40%) | 10 of 17 (59%) | 13 of 41 (32%) | $8.51 | 5.8 min |
| Up to 4 groups | 27 of 58 (47%) | 10 of 17 (59%) | 17 of 41 (41%) | $5.77 | 4.6 min |
| **Now: up to 4 groups, trimmed prompt** | **25 of 58 (43%)** | **10 of 17 (59%)** | **15 of 41 (37%)** | $5.50 | 4.3 min |

Most of the cost is the review passes themselves. Each one makes about 22 tool calls
(reading and searching files), and every call re-reads the whole conversation so far, so
more passes cost almost proportionally more. Trimming the prompt (CSync checklist out of the
review, workflow sections of AGENTS.md out, learned patterns one line each) saved only 5%:
the reviewer made more tool calls to read what it no longer had.

**Cost of a normal push** (full pipeline: CSync checks, review, verify; list price):

| Push | Cost | Time |
|---|---|---|
| 1 file, 26 lines | $0.64 | ~1 min |
| 4 files, 97 lines | $0.80 | ~1.5 min |
| 15 files, 186 lines | $3.71 | ~4 min |
| Whole PR, 37 to 123 files | $3.50 to $8.60 | 4 to 5.5 min |
| Same commits pushed again | $0 | instant |

Fixing adds one more Claude call when something needs fixing. The CSync checks cost nothing
unless a pattern hit needs Claude to read it.

**In short:** pushguard finds about half of the Majors CodeRabbit raises in its first
round. That makes it a good fallback when CodeRabbit is rate limited, but not a
replacement.

**CSync phase**, replayed on 12 commits: it flagged 1 of the 4 real CSync failures. It also
raised false alarms on 5 of the 8 commits that passed, all from wording patterns, which is
why pattern hits only warn by default.

Costs are list prices for reviewing a whole PR. A normal push reviews only its new commits,
so it costs much less.
