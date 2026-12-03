#!/usr/bin/env python3
"""pushguard: security scanners and a headless Claude Code review on every push.

Stages: scanners -> review -> verify each finding -> fix and commit -> report table -> gate.

Usage:
  pushguard.py hook <remote> <url>        called by the pre-push hook; refs on stdin
  pushguard.py [review] [--base REF] [--full] [--fix]
                                          manual review of HEAD; nothing is pushed

Stdlib only, Python 3.9+. Uses your Claude Code login (no API key).
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
from pathlib import Path

HOME_DIR = Path(__file__).resolve().parent
CONFIG_PATH = HOME_DIR / "config.json"
STATE_DIR = Path(os.environ.get("PUSHGUARD_STATE_DIR") or os.environ.get("AI_REVIEWER_STATE_DIR") or HOME_DIR / ".state")
REPORT_DIR = Path(os.environ.get("PUSHGUARD_REPORT_DIR") or os.environ.get("AI_REVIEWER_REPORT_DIR") or HOME_DIR / "reports")
ZERO = "0" * 40
PROMPT_VERSION = "7"
SEVERITIES = ["critical", "major", "minor"]
CATEGORIES = ["bug", "security", "repo-rule", "performance", "other"]

for extra in (str(Path.home() / ".local/bin"), "/opt/homebrew/bin"):
    if extra not in os.environ.get("PATH", "").split(":"):
        os.environ["PATH"] = extra + ":" + os.environ.get("PATH", "")

USE_COLOR = sys.stderr.isatty()


def color(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def say(text=""):
    print(text, file=sys.stderr, flush=True)


# ----------------------------------------------------------------- git helpers

def run(args, cwd=None, check=True, timeout=None, input_text=None, env=None):
    proc = subprocess.run(args, cwd=cwd, input=input_text, capture_output=True, text=True, timeout=timeout,
                          env=None if env is None else {**os.environ, **env})
    if check and proc.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])} failed: {proc.stderr.strip()[:500]}")
    return proc


def git(repo, *args, check=True):
    return run(["git", *args], cwd=repo, check=check).stdout.strip()


def object_exists(repo, sha):
    return run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=repo, check=False).returncode == 0


def is_ancestor(repo, older, newer):
    return run(["git", "merge-base", "--is-ancestor", older, newer], cwd=repo, check=False).returncode == 0


def repo_name(repo):
    common = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    return common.parent.name


# ----------------------------------------------------------------- range plan

def plan_hook_range(repo, local_sha, remote_sha, default_branch):
    """What a push adds. Already-pushed commits were reviewed at the previous push."""
    if remote_sha != ZERO and object_exists(repo, remote_sha) and is_ancestor(repo, remote_sha, local_sha):
        return remote_sha, "incremental"
    base = git(repo, "merge-base", local_sha, default_branch)
    if remote_sha == ZERO:
        return base, "full (first push of this branch)"
    return base, "full (history rewritten: rebase or force push)"


def plan_manual_range(repo, head, default_branch, base_ref, full):
    if base_ref:
        return git(repo, "rev-parse", base_ref), f"manual (since {base_ref})"
    branch_base = git(repo, "merge-base", head, default_branch)
    if full:
        return branch_base, "full (whole branch)"
    upstream = git(repo, "rev-parse", "--verify", "-q", "@{u}", check=False)
    if upstream and is_ancestor(repo, upstream, head) and upstream != head:
        return upstream, "incremental (unpushed commits)"
    return branch_base, "full (whole branch)"


def load_excludes(repo, cfg):
    globs = list(cfg.get("exclude", []))
    rules = repo / ".coderabbit.yaml"
    if rules.exists():
        globs += re.findall(r'^\s*-\s*["\']!([^"\']+)["\']', rules.read_text(), re.M)
    return globs


def excluded(path, globs):
    for g in globs:
        if fnmatch.fnmatch(path, g) or (g.startswith("**/") and fnmatch.fnmatch(path, g[3:])):
            return True
    return False


def reviewable_files(repo, base, head, default_branch, globs):
    changed = git(repo, "diff", "--name-only", "--diff-filter=ACMR", base, head).splitlines()
    # Only files this branch itself changed, so merging main in does not drag
    # other people's work into the review.
    branch_base = git(repo, "merge-base", head, default_branch)
    own = set(git(repo, "diff", "--name-only", branch_base, head).splitlines())
    return [f for f in changed if f in own and not excluded(f, globs)]


def build_diff(repo, base, head, files, max_chars):
    parts, omitted, total = [], [], 0
    for f in files:
        d = git(repo, "diff", "-U5", base, head, "--", f)
        if total + len(d) > max_chars:
            omitted.append(f)
            continue
        parts.append(d)
        total += len(d)
    return "\n".join(parts), omitted


# ----------------------------------------------------------------- scanners

def export_files(repo, head, files, dest):
    """Scan the committed version of each file, not the working tree."""
    if not files:
        return
    archive = Path(dest) / "_head.tar"
    run(["git", "archive", "--format=tar", "-o", str(archive), head, "--", *files], cwd=repo)
    with tarfile.open(archive) as tar:
        tar.extractall(dest)
    archive.unlink()


def scan_gitleaks(repo, base, head):
    exe = shutil.which("gitleaks")
    if not exe:
        return None, "not installed"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "leaks.json"
        common = ["--log-opts", f"{base}..{head}", "--redact", "--no-banner",
                  "--report-format", "json", "--report-path", str(out), "--exit-code", "0"]
        has_git_cmd = run([exe, "git", "--help"], check=False).returncode == 0
        args = [exe, "git", *common, "."] if has_git_cmd else [exe, "detect", "--source", ".", *common]
        run(args, cwd=repo, check=False, timeout=300)
        data = json.loads(out.read_text() or "[]") if out.exists() else []
    return [{
        "source": "gitleaks", "severity": "critical", "category": "security",
        "file": d.get("File"), "line": d.get("StartLine") or 0,
        "title": f"Possible secret ({d.get('Description')})",
        "explanation": f"gitleaks rule {d.get('RuleID')} matched in commit {str(d.get('Commit'))[:9]}.",
        "suggestion": "Remove it from the commit and rotate the credential.",
    } for d in data], None


def scan_semgrep(scan_dir, files):
    exe = shutil.which("semgrep")
    if not exe:
        return None, "not installed"
    if not files:
        return [], None
    proc = run([exe, "scan", "--config", "p/default", "--metrics", "off", "--json", "--quiet", *files],
               cwd=scan_dir, check=False, timeout=600)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return None, "failed"
    sev = {"ERROR": "major", "WARNING": "minor", "INFO": "minor"}
    return [{
        "source": "semgrep", "severity": sev.get(r["extra"].get("severity"), "minor"), "category": "security",
        "file": r["path"], "line": r["start"]["line"], "title": f"semgrep: {r['check_id'].split('.')[-1]}",
        "explanation": r["extra"].get("message", "").strip()[:400], "suggestion": "",
    } for r in data.get("results", [])], None


def scan_bandit(scan_dir, files):
    py = [f for f in files if f.endswith(".py")]
    exe = shutil.which("bandit")
    if not exe:
        return None, "not installed"
    if not py:
        return [], None
    proc = run([exe, "-q", "-f", "json", "-ll", *py], cwd=scan_dir, check=False, timeout=300)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return None, "failed"
    sev = {"HIGH": "major", "MEDIUM": "minor", "LOW": "minor"}
    return [{
        "source": "bandit", "severity": sev.get(r.get("issue_severity"), "minor"), "category": "security",
        "file": r["filename"], "line": r["line_number"], "title": f"bandit {r['test_id']}",
        "explanation": r["issue_text"], "suggestion": "",
    } for r in data.get("results", [])], None


def run_scanners(repo, base, head, files, cfg):
    enabled = cfg.get("scanners", {})
    findings, status = [], {}
    if enabled.get("gitleaks", True):
        res, note = scan_gitleaks(repo, base, head)
        status["gitleaks"] = note or f"{len(res)} hit(s)"
        findings += res or []
    with tempfile.TemporaryDirectory() as tmp:
        export_files(repo, head, files, tmp)
        for name, fn in (("semgrep", scan_semgrep), ("bandit", scan_bandit)):
            if enabled.get(name, True):
                res, note = fn(tmp, files)
                status[name] = note or f"{len(res)} hit(s)"
                findings += res or []
    return findings, status


# ----------------------------------------------------------------- repo detection

def protected(path, cfg):
    return any(fnmatch.fnmatch(path, g) for g in cfg.get("fix", {}).get("protected_paths", []))


def detect_default_branch(repo, cfg):
    """config default_branch, unless it is "auto" or missing: then origin/HEAD, origin/main, origin/master."""
    want = cfg.get("default_branch", "auto")
    if want and want != "auto" and git(repo, "rev-parse", "--verify", "-q", want, check=False):
        return want
    ref = git(repo, "symbolic-ref", "-q", "refs/remotes/origin/HEAD", check=False)
    if ref:
        return ref.replace("refs/remotes/", "")
    for cand in ("origin/main", "origin/master", "main", "master"):
        if git(repo, "rev-parse", "--verify", "-q", cand, check=False):
            return cand
    return "HEAD"


def detect_check_command(repo, cfg, changed):
    """The command that must pass before fixes are committed. fix.post_fix_command "auto" picks the
    repo's own check: scripts/verify.sh, else package.json lint/typecheck scripts, else ruff on changed
    Python files. Returns None when the repo has none."""
    cmd = cfg.get("fix", {}).get("post_fix_command", "auto")
    if cmd and cmd != "auto":
        first = cmd.split()[0]
        return None if first.startswith("./") and not (repo / first).exists() else cmd
    verify = repo / "scripts" / "verify.sh"
    if verify.exists():
        return "./scripts/verify.sh --changed" if "--changed" in verify.read_text(errors="replace") else "./scripts/verify.sh"
    pkg = repo / "package.json"
    if pkg.exists():
        try:
            scripts = json.loads(pkg.read_text()).get("scripts", {})
        except (OSError, json.JSONDecodeError):
            scripts = {}
        runner = ("pnpm" if (repo / "pnpm-lock.yaml").exists() else "yarn" if (repo / "yarn.lock").exists()
                  else "bun run" if (repo / "bun.lockb").exists() else "npm run -s")
        names = [n for n in ("lint", "typecheck", "type-check", "tsc") if n in scripts]
        if names:
            return " && ".join(f"{runner} {n}" for n in names)
    py = [f for f in changed if f.endswith(".py")]
    if py and shutil.which("ruff"):
        return "ruff check " + " ".join(f"'{f}'" for f in py)
    return None


# ----------------------------------------------------------------- Claude

READ_TOOLS = "Read,Grep,Glob,Bash(git diff:*),Bash(git show:*),Bash(git log:*)"


def claude(repo, system, prompt, schema, cfg, tools="Read,Grep,Glob,Bash", allowed=READ_TOOLS, effort=None):
    exe = shutil.which("claude")
    if not exe:
        raise RuntimeError("claude command not found")
    c = cfg.get("claude", {})
    args = [
        exe, "-p", "--output-format", "json", "--json-schema", json.dumps(schema),
        "--no-session-persistence", "--system-prompt", system,
        "--tools", tools, "--allowedTools", allowed,
        "--strict-mcp-config", "--disable-slash-commands", "--setting-sources", "",
        "--effort", effort or c.get("effort", "high"),
        "--max-budget-usd", str(c.get("max_budget_usd", 3)),
    ]
    if c.get("model"):
        args += ["--model", c["model"]]
    proc = run(args, cwd=repo, check=False, timeout=c.get("timeout_seconds", 600), input_text=prompt)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"claude returned no JSON: {(proc.stderr or proc.stdout).strip()[:300]}")
    if data.get("is_error") or not data.get("structured_output"):
        raise RuntimeError(f"claude error: {str(data.get('result'))[:300]}")
    return data["structured_output"], float(data.get("total_cost_usd") or 0)


FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "file": {"type": "string"},
        "line": {"type": "integer"},
        "severity": {"type": "string", "enum": SEVERITIES},
        "category": {"type": "string", "enum": CATEGORIES},
        "title": {"type": "string"},
        "explanation": {"type": "string"},
        "suggestion": {"type": "string"},
    },
    "required": ["file", "line", "severity", "category", "title", "explanation", "suggestion"],
    "additionalProperties": False,
}

REVIEW_SYSTEM = """You are a meticulous senior code reviewer running before a git push. The goal is
that after this push the pull request needs no further review comments, so report EVERY real
defect in the lines this push adds or changes, including minor ones. Do not cap the number.

Work through each changed function, endpoint, component, migration and seed against the
checklist sections you are given in <focus>.

Use Read, Grep, Glob and read-only git commands to see how changed code is called and what
it calls before you claim a defect; drop anything you cannot support from the code. Do not
report pure style, formatting or naming taste, or anything ruff, mypy, eslint or tsc enforce.

Severity: critical = will break production, lose or corrupt data, or leak secrets; major = wrong behaviour or wrong data on a normal path; minor = an edge
case, a misleading doc/comment/test, or a low-impact defect. For previous findings, list the
ids this push fixes."""

REVIEW_CHECKLIST = {
    "logic": """1. Inputs and validation: empty, whitespace-only, None, wrong type, out of range, duplicates,
   case and non-ASCII text; every rule the UI enforces is also enforced on the server.
2. Business rules: limits, date and period boundaries, effective dating, overlaps, status
   transitions, and rules that can be bypassed by another path (backdating, a different
   endpoint, bulk or import paths, a second request).
3. Data integrity: transactions and partial writes, stale or concurrent saves that overwrite or
   delete data, uniqueness, orphans and cascades, reading back exactly the rows written,
   migrations and seeds consistent with the models and with each other.
4. Errors: missing rows, tables or keys; exceptions that become 500s; failures shown as an empty
   result; wrong status codes; resources not released (transactions held open, files).
5. Security and authorization: users reading or changing other users' data, injection, secrets.""",
    "contracts": """6. Contracts: request/response schemas match behaviour; OpenAPI descriptions and examples are
   true; frontend and backend agree on fields, types and units; older clients that omit fields.
7. Frontend: stale state when switching items, periods or pages (keys, effect dependencies);
   disabled and read-only states; loading, error and empty states; pagination and repeated
   headers; date, time zone and number display.
8. Performance: N+1 queries, full scans where a targeted query or index fits, loading every row
   to count or check existence, repeated work inside loops.
9. Docs and tests the change makes wrong: comments, docstrings, README or docs entries,
   tests that assert the wrong thing or no longer cover the change.""",
}


# Extra questions per kind of file. Projects add their own lists with review.areas.<area>.rules_files.
AREA_CHECKLIST = {
    "frontend": """For every changed component, hook and handler, ask:
F1. While a request is pending: can the user submit twice, page, switch item or close the panel?
    Are edits typed during a save overwritten by the response? Does a late response close or
    change a dialog, selection or banner that now belongs to a different item?
F2. When a request fails: is the error shown with a way to retry, or does it look like "no
    results", a blank panel or a disabled control? Check every query's error path, not only one.
F3. When the selected item, period, page or source data changes: are drafts, open editors,
    pickers, searches and selections reset or re-derived (key, effect dependencies)? Does
    useState(initialFromProps) keep stale values?
F4. Unsaved changes: do navigation, version switches and close buttons go through the
    unsaved-changes guard? Does Cancel restore exactly the saved state?
F5. Keyboard and accessibility: can every new control be reached and operated by keyboard?
    Do roles match the keyboard behaviour? Is focus restored after a row, note or dialog is
    removed or closed? Are inputs linked to their error text? Is text contrast sufficient?
F6. Lists and search: does search or selection cover every page, not only the first? Are list
    keys stable ids, not positions? Do sizes come from measurement, not assumed pixel values?
F7. Values: units, time zones, formats and labels match what the backend returns and what the
    user's settings say; read-only views use the same formatting as editable ones.""",
    "backend": """For every changed endpoint, service, model, migration and seed, ask:
B1. Check-then-write: can two requests pass the same check before either writes? Is the read
    and the write in one transaction, with a unique constraint or lock where it matters?
B2. Dates: time zones, DST, overnight spans, inclusive/exclusive period ends, and the
    configuration version in force on that date (not today's or the earliest).
B3. Derived data: after this write, are stored totals, balances, generated rows and caches that
    depend on it recomputed, retired or restored symmetrically?
B4. Bad input: does it get 422 (invalid) or 409 (conflict) instead of a 500? Are the status codes
    and fields documented in the OpenAPI description true?
B5. Scale: unbounded reads, loading every row to count or check existence, per-row queries,
    silent caps that drop data, missing indexes for new filters.
B6. Schema and seeds: does an existing database get the change (migration or backfill), not only
    a fresh one? Are seed ids and references still consistent?
B7. Deletes and type changes: what happens to rows that reference the changed row?
B8. Tests: fixed dates that will expire, missing cleanup, global settings not restored, asserts
    that no longer test the change.""",
    "docs": """For every changed document, ask:
D1. Is a behaviour that depends on configuration stated as always true?
D2. Does a new fact leave an older conflicting statement elsewhere in the same file or docs?
D3. Do status, tracker, index and coverage files that list this item still agree with it?
D4. Do links, paths, ids and labels point at things that exist and match the code?
D5. Are limitations recorded where the repository says they belong?
D6. Was a generated file edited by hand instead of regenerated? Does the Markdown render?""",
}


def file_area(path, cfg):
    for area, spec in cfg.get("review", {}).get("areas", {}).items():
        if any(fnmatch.fnmatch(path, g) for g in spec.get("globs", [])):
            return area
    return "other"


def area_rules(area, cfg):
    """The built-in questions for an area plus the project's own pattern lists for it."""
    parts = [AREA_CHECKLIST.get(area, "")]
    for name in cfg.get("review", {}).get("areas", {}).get(area, {}).get("rules_files", []):
        p = Path(name) if Path(name).is_absolute() else HOME_DIR / name
        if p.exists():
            parts.append(f"Defect patterns this repository has had before ({area}). Use them as questions to "
                         f"ask of the new code; report only what the code really does:\n{p.read_text()}")
    return "\n\n".join(x for x in parts if x)


def plan_passes(files, cfg):
    """Split a push into review passes. Small pushes: one group of files, reviewed by review_passes
    focused passes. Big pushes: groups of at most max_files_per_pass files of one area each."""
    rcfg = cfg.get("review", {})
    per = max(1, int(rcfg.get("max_files_per_pass", 12)))
    if len(files) <= per:
        return [files]
    by_area = {}
    for f in files:
        by_area.setdefault(file_area(f, cfg), []).append(f)
    max_passes = max(1, int(rcfg.get("max_passes", 8)))
    while True:
        groups = [fs[i:i + per] for fs in by_area.values() for i in range(0, len(fs), per)]
        if len(groups) <= max_passes:
            return groups
        per += 2


REVIEW_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "findings": {"type": "array", "items": FINDING_SCHEMA},
        "resolved_previous": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "findings", "resolved_previous"],
    "additionalProperties": False,
}

VERIFY_SYSTEM = """You check code review findings before anyone acts on them. Be skeptical:
reviewers and scanners produce false positives. For each numbered finding, open the code
with Read, Grep and read-only git commands and decide:
- valid: is the problem real in the current code, exactly as described?
- need_to_fix: "yes" for every real defect, minor ones included (the goal is a pull request
  that needs no further review); "optional" only for a pure preference with no defect;
  "no" if it is not valid. Merge duplicates: mark the weaker copy "no".
- severity: confirm it, or correct it if the reviewer over- or under-rated it.
- reason: one short sentence with the evidence you found.
Return one verdict per finding index."""

VERIFY_SCHEMA = {
    "type": "object",
    "properties": {"verdicts": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "index": {"type": "integer"},
            "valid": {"type": "boolean"},
            "need_to_fix": {"type": "string", "enum": ["yes", "optional", "no"]},
            "severity": {"type": "string", "enum": SEVERITIES},
            "reason": {"type": "string"},
        },
        "required": ["index", "valid", "need_to_fix", "severity", "reason"],
        "additionalProperties": False,
    }}},
    "required": ["verdicts"],
    "additionalProperties": False,
}

FIX_SYSTEM = """You fix confirmed code review findings in a git working tree.
Fix only the numbered findings you are given, with the smallest correct change. Do not
refactor, rename, reformat, or touch unrelated code. Follow the repository rules. Use
Read before every Edit. If a fix is unsafe or needs a product decision, leave the code
alone and say why. Report one result per finding index: resolved true/false and, in one
short line, what you changed or why you did not."""

FIX_SCHEMA = {
    "type": "object",
    "properties": {"results": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "index": {"type": "integer"},
            "resolved": {"type": "boolean"},
            "what_was_done": {"type": "string"},
        },
        "required": ["index", "resolved", "what_was_done"],
        "additionalProperties": False,
    }}},
    "required": ["results"],
    "additionalProperties": False,
}


def repo_enabled(repo, cfg):
    names = cfg.get("enabled_repos", [])
    return "*" in names or repo_name(repo) in names


def doc_sections(text, drop):
    """Keep a Markdown file's "## " sections whose heading matches none of the drop words."""
    if not drop:
        return text
    parts = re.split(r"(?m)^(?=## )", text)
    keep = [x for i, x in enumerate(parts)
            if i == 0 or not any(w.lower() in x.split("\n", 1)[0].lower() for w in drop)]
    return "".join(keep)


def rules_text(repo, cfg):
    """Rules for Claude: the repo's own rule files and docs, plus any extra rule files in config."""
    rules = []
    for name in cfg.get("rules_files", []):
        p = repo / name
        if p.exists():
            rules.append(f"<file name=\"{name}\">\n{p.read_text()}\n</file>")
    for name in cfg.get("extra_rules_files", []):
        p = Path(name) if Path(name).is_absolute() else HOME_DIR / name
        if p.exists():
            rules.append(f"<file name=\"{p.name}\">\n{p.read_text()}\n</file>")
    budget = int(cfg.get("review", {}).get("repo_docs_max_chars", 50000))
    for name in cfg.get("review", {}).get("repo_docs", ["AGENTS.md", "CLAUDE.md"]):
        p = repo / name
        if p.exists() and budget > 0:
            text = doc_sections(p.read_text(errors="replace"),
                                cfg.get("review", {}).get("repo_docs_drop_sections", []))[:budget]
            budget -= len(text)
            rules.append(f"<file name=\"{name}\">\nThe repository's own conventions: a change that breaks one "
                         f"is a defect.\n{text}\n</file>")
    return "\n".join(rules) or "none"


def numbered(items):
    return "\n".join(
        f"[{i}] ({it['source']}) {it['file']}:{it['line']} [{it['severity']}] {it['title']}\n"
        f"    {it.get('explanation', '')[:600]}" for i, it in enumerate(items)) or "none"


def review_prompt(repo, ctx):
    previous = "\n".join(f"[{f['id']}] {f['file']}:{f['line']} ({f['severity']}) {f['title']}"
                         for f in ctx["previous"]) or "none"
    omitted = ""
    if ctx["omitted"]:
        omitted = ("\nLeft out of the diff for size; inspect with "
                   f"`git diff {ctx['base'][:12]} {ctx['head'][:12]} -- <file>`:\n" + "\n".join(ctx["omitted"]))
    return f"""<repository_rules>
{ctx['rules']}
</repository_rules>

Review mode: {ctx['mode']}
Range: {ctx['base'][:12]}..{ctx['head'][:12]} on branch {ctx['branch']}

<commits>
{ctx['commits']}
</commits>

<scanner_findings_already_reported>
{numbered(ctx['scanner'])}
</scanner_findings_already_reported>

<previous_open_findings>
{previous}
</previous_open_findings>

<diff>
{ctx['diff']}
</diff>{omitted}
"""


# ----------------------------------------------------------------- state

def finding_id(f):
    raw = f"{f['file']}|{f.get('category', '')}|{f['title'].lower()}"
    return hashlib.sha1(raw.encode()).hexdigest()[:8]


def state_path(name, branch):
    return STATE_DIR / name / f"{re.sub(r'[^A-Za-z0-9._-]', '_', branch)}.json"


def load_state(path):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {"open_findings": [], "cache": {}}


def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    state["cache"] = dict(list(state.get("cache", {}).items())[-20:])
    path.write_text(json.dumps(state, indent=2))


# ----------------------------------------------------------------- report

def wrap(text, width):
    return textwrap.wrap(str(text), width) or [""]


def table_terminal(items):
    cols = [("S.No.", 5), ("Issue", 46), ("Severity", 9), ("Need to fix", 11), ("Resolved", 44)]
    sev_color = {"critical": "1;31", "major": "33", "minor": "36"}
    sep = "+" + "+".join("-" * (w + 2) for _, w in cols) + "+"
    out = [sep, "|" + "|".join(f" {n:<{w}} " for n, w in cols) + "|", sep]
    for i, it in enumerate(items, 1):
        cells = [str(i), f"{it['file']}:{it['line']} {it['title']}", it["severity"], it["need_to_fix"], it["resolved"]]
        wrapped = [wrap(c, w) for c, (_, w) in zip(cells, cols)]
        for r in range(max(len(x) for x in wrapped)):
            row = []
            for ci, (x, (_, w)) in enumerate(zip(wrapped, cols)):
                cell = f"{(x[r] if r < len(x) else ''):<{w}}"
                if ci == 2 and r == 0:
                    cell = color(cell, sev_color.get(it["severity"], "0"))
                row.append(f" {cell} ")
            out.append("|" + "|".join(row) + "|")
        out.append(sep)
    return "\n".join(out)


def table_markdown(items):
    rows = ["| S.No. | Issue | Severity | Need to fix | Resolved |", "|---|---|---|---|---|"]
    for i, it in enumerate(items, 1):
        issue = f"`{it['file']}:{it['line']}` {it['title']}".replace("|", "\\|")
        rows.append(f"| {i} | {issue} | {it['severity']} | {it['need_to_fix']} | "
                    f"{str(it['resolved']).replace('|', '/')} |")
    return "\n".join(rows)


def write_report(name, branch, head, header, items, summary, meta):
    path = REPORT_DIR / name / re.sub(r"[^A-Za-z0-9._-]", "_", branch) / f"{head[:12]}{head[40:]}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    details = "\n".join(
        f"{i}. **{it['title']}** (`{it['file']}:{it['line']}`, {it['source']})  \n   {it.get('explanation', '')}  \n"
        f"   Check: {it.get('verify_reason', '')}" for i, it in enumerate(items, 1))
    path.write_text(f"# pushguard: {branch}\n\n{header}\n\n{table_markdown(items) if items else 'No issues.'}"
                    f"\n\n**Summary:** {summary}\n\n## Details\n\n{details or 'None'}\n\n_{meta}_\n")
    return path


# ----------------------------------------------------------------- stages

def verify_items(repo, cfg, items, base, head):
    """Second Claude pass: valid? need to fix? severity? Mutates items, returns the cost."""
    verify, cost = claude(repo, VERIFY_SYSTEM,
                          f"Range {base[:12]}..{head[:12]}\n\n<findings>\n{numbered(items)}\n</findings>",
                          VERIFY_SCHEMA, cfg, effort=cfg.get("claude", {}).get("verify_effort", "medium"))
    verdicts = {v["index"]: v for v in verify["verdicts"]}
    for i, it in enumerate(items):
        v = verdicts.get(i)
        if v:
            it["valid"], it["need_to_fix"], it["verify_reason"] = v["valid"], v["need_to_fix"], v["reason"]
            it["severity"] = v["severity"]
        else:
            it["valid"], it["need_to_fix"], it["verify_reason"] = True, "yes", "not checked"
    return cost


def finish_items(items):
    for it in items:
        it.setdefault("valid", True)
        it.setdefault("need_to_fix", "yes")
        it["resolved"] = "-" if it["need_to_fix"] == "no" else "No (not fixed yet)"
    items.sort(key=lambda x: (["yes", "optional", "no"].index(x["need_to_fix"]), SEVERITIES.index(x["severity"])))
    return items


def stage_review(repo, cfg, base, head, mode, branch, use_cache=True):
    """Review + verify. Returns a result dict, or None when there is nothing to review."""
    name = repo_name(repo)
    files = reviewable_files(repo, base, head, cfg["default_branch"], load_excludes(repo, cfg))
    if not files:
        say(color(f"pushguard: nothing reviewable in {base[:9]}..{head[:9]} ({mode}).", "2"))
        return None
    spath = state_path(name, branch)
    state = load_state(spath)
    key = hashlib.sha256(f"{PROMPT_VERSION}|{base}|{head}|{','.join(files)}".encode()).hexdigest()[:16]
    if use_cache and key in state.get("cache", {}):
        res = state["cache"][key]
        res["cached"] = True
        return res

    started = time.time()
    say(color(f"pushguard [{mode}] {len(files)} file(s) {base[:9]}..{head[:9]}", "1"))
    say(color("  1/3 scanners…", "2"))
    scanner, scanner_status = run_scanners(repo, base, head, files, cfg)
    commits = git(repo, "log", "--no-merges", "--format=%h %s", f"{base}..{head}") or "(merge only)"
    ctx = {"cfg": cfg, "mode": mode, "base": base, "head": head, "branch": branch, "commits": commits,
           "rules": rules_text(repo, cfg), "scanner": scanner,
           "previous": state.get("open_findings", [])}

    review, cost = {"findings": [], "resolved_previous": [], "summary": ""}, 0.0
    if files:
        jobs = []
        groups = plan_passes(files, cfg)
        stat = git(repo, "diff", "--numstat", base, head, "--", *files)
        changed_lines = sum(int(a) + int(b) for a, b, *_ in (ln.split("\t") for ln in stat.splitlines())
                            if a.isdigit() and b.isdigit())
        small = changed_lines < int(cfg.get("review", {}).get("single_pass_under_lines", 200))
        max_chars = cfg.get("max_diff_chars", 120000)
        for group in groups:
            areas = sorted({file_area(f, cfg) for f in group})
            extra = "\n\n".join(area_rules(a, cfg) for a in areas)
            diff, omitted = build_diff(repo, base, head, group, max_chars)
            others = [f for f in files if f not in group]
            note = ("" if not others else "\n\nOther files in this push are reviewed in separate passes. Read them "
                    "when you need to check a contract, but report only defects in the files of this diff:\n"
                    + "\n".join(others[:200]))
            prompt = review_prompt(repo, dict(ctx, diff=diff, omitted=omitted)) + note
            if len(groups) == 1 and cfg.get("review_passes", 2) >= 2 and not small:
                focuses = list(REVIEW_CHECKLIST.values())
                focuses[-1] += "\n\n" + extra
            else:
                focuses = ["\n".join(REVIEW_CHECKLIST.values()) + "\n\n" + extra]
            jobs += [(f, prompt) for f in focuses]
        say(color(f"  2/3 Claude review ({len(jobs)} pass(es) over {len(groups)} group(s) of files)…", "2"))
        from concurrent.futures import ThreadPoolExecutor
        par = max(1, int(cfg.get("review", {}).get("parallel", 4)))
        with ThreadPoolExecutor(min(par, len(jobs))) as ex:
            outs = list(ex.map(lambda j: claude(repo, REVIEW_SYSTEM, f"{j[1]}\n\n<focus>\n{j[0]}\n</focus>",
                                                REVIEW_SCHEMA, cfg), jobs))
        review = {"findings": [x for o, _ in outs for x in o["findings"]],
                  "resolved_previous": sorted({r for o, _ in outs for r in o.get("resolved_previous", [])}),
                  "summary": " ".join(o.get("summary", "") for o, _ in outs).strip()}
        cost = sum(c for _, c in outs)
        seen = set()
        review["findings"] = [f for f in review["findings"]
                              if not ((f["file"], f["line"], f["title"].lower()) in seen
                                      or seen.add((f["file"], f["line"], f["title"].lower())))]
    prev_ids = {f["id"] for f in ctx["previous"]}
    resolved_prev = set(review.get("resolved_previous", [])) & prev_ids
    items = []
    for f in review["findings"]:
        f["id"], f["source"] = finding_id(f), "claude"
        if f["id"] not in prev_ids:
            items.append(f)
    for f in ctx["previous"]:
        if f["id"] not in resolved_prev:
            items.append(dict(f, source="earlier push"))
    for f in scanner:
        f["id"] = finding_id(f)
        items.append(f)

    if items and cfg.get("verify", True):
        say(color(f"  3/3 checking {len(items)} finding(s)…", "2"))
        cost += verify_items(repo, cfg, items, base, head)
    items = finish_items(items)

    res = {"name": name, "branch": branch, "base": base, "head": head, "mode": mode, "files": files,
           "items": items, "summary": review.get("summary", ""), "scanner_status": scanner_status,
           "resolved_prev": len(resolved_prev), "cost": round(cost, 4),
           "seconds": round(time.time() - started), "cached": False}
    state["open_findings"] = [{k: it[k] for k in ("id", "file", "line", "severity", "category", "title")}
                              for it in items if it["source"] != "earlier push" or it["need_to_fix"] != "no"
                              if it["valid"]]
    state.setdefault("cache", {})[key] = res
    save_state(spath, state)
    return res


def stage_fix(repo, cfg, res):
    todo = [it for it in res["items"] if it["need_to_fix"] == "yes" and it["valid"] and it["source"] != "gitleaks"]
    if not todo:
        return 0.0
    dirty = set(git(repo, "diff", "--name-only").splitlines()) | set(git(repo, "diff", "--name-only", "--cached").splitlines())
    fixable = []
    for it in todo:
        if it.get("no_autofix"):
            it["resolved"] = f"No: {it['no_autofix']}"
        elif protected(it["file"], cfg):
            it["resolved"] = "No: protected path, report it instead of editing"
        elif it["file"] in dirty:
            it["resolved"] = "No: file has uncommitted changes, fix by hand"
        else:
            fixable.append(it)
    if not fixable:
        return 0.0
    say(color(f"  fixing {len(fixable)} issue(s)…", "2"))
    prompt = "Fix these confirmed findings:\n\n" + "\n".join(
        f"[{i}] {it['file']}:{it['line']} [{it['severity']}] {it['title']}\n    {it.get('explanation', '')}\n"
        f"    Suggested fix: {it.get('suggestion', '')}" for i, it in enumerate(fixable)) + \
        f"\n\n<repository_rules>\n{rules_text(repo, cfg)}\n</repository_rules>"
    out, cost = claude(repo, FIX_SYSTEM, prompt, FIX_SCHEMA, cfg, tools="Read,Grep,Glob,Edit",
                       allowed="Read,Grep,Glob,Edit")
    by_index = {r["index"]: r for r in out["results"]}
    for i, it in enumerate(fixable):
        r = by_index.get(i)
        if r:
            it["resolved"] = ("Yes: " if r["resolved"] else "No: ") + r["what_was_done"]
    check = detect_check_command(repo, cfg, git(repo, "diff", "--name-only").splitlines())
    if not check:
        res["post_fix_check"] = "none (no lint/type check found in this repo)"
    if check and git(repo, "diff", "--name-only"):
        say(color(f"  running {check}…", "2"))
        p = run(["/bin/sh", "-c", check], cwd=repo, check=False, timeout=900)
        res["post_fix_check"] = "passed" if p.returncode == 0 else "FAILED (see output above)"
        if p.returncode != 0:
            say((p.stdout + p.stderr)[-3000:])
    return cost


def show(res, fixed=False, cfg=None):
    items = res["items"]
    header = (f"Mode: {res['mode']} · Range: `{res['base'][:12]}..{res['head'][:12]}` · Files: {len(res['files'])} · "
              f"Scanners: " + (", ".join(f"{k} {v}" for k, v in res["scanner_status"].items()) or "none"))
    say(color(f"━━ {res.get('phase', 'Code review')} · {res['branch']} · {res['mode']}", "1"))
    say(header.replace("`", ""))
    if items:
        say(table_terminal(items))
    else:
        say(color("No issues found.", "32"))
    if res.get("resolved_prev"):
        say(color(f"Resolved since last push: {res['resolved_prev']}", "32"))
    if res.get("summary"):
        say(f"Summary: {res['summary']}")
    if res.get("post_fix_check"):
        say(f"Checks after fixing: {res['post_fix_check']}")
    meta = (f"{res['seconds']}s · ${res['cost']:.3f} at list price (counts against your Claude plan, "
            f"or billed with API billing)" + (" · cached, no tokens used" if res.get("cached") else ""))
    say(color(meta, "2"))
    path = write_report(res["name"], res["branch"], res["head"], header, items, res["summary"], meta)
    say(color(f"Report: {path}", "2"))


def ask(question):
    try:
        with open("/dev/tty", "r+") as tty:
            tty.write(question)
            tty.flush()
            return tty.readline().strip().lower() in ("y", "yes")
    except OSError:
        return None  # no terminal (for example a VS Code push)


def is_fixed(it):
    return str(it.get("resolved", "")).startswith("Yes")


def blocking(res, cfg):
    block_sev = set(cfg.get("block_on", ["critical"]))
    return any(
        it["valid"] and it["need_to_fix"] == "yes" and
        (it["severity"] in block_sev or (it["source"] == "gitleaks" and cfg.get("block_on_secrets", True)))
        for it in res["items"] if it["source"] != "earlier push" and not is_fixed(it))


def commit_fixes(repo, res, before_dirty, message="fix: address pre-push review findings"):
    """Commit only the files the fixer changed. Returns the new commit sha, or None."""
    changed = [f for f in git(repo, "diff", "--name-only").splitlines() if f not in before_dirty]
    if not changed:
        return None
    fixed = [it for it in res["items"] if is_fixed(it)]
    body = "\n".join(f"- {it['file']}:{it['line']} {it['title'][:90]}" for it in fixed[:30])
    run(["git", "add", "--", *changed], cwd=repo)
    p = run(["git", "commit", "-q", "-m", message, "-m", body or "Pre-push review fixes."],
            cwd=repo, check=False, timeout=900)
    if p.returncode != 0:
        say((p.stdout + p.stderr)[-3000:])
        run(["git", "reset", "-q", "--", *changed], cwd=repo, check=False)
        return None
    return git(repo, "rev-parse", "HEAD")


def push_mode(cfg):
    """manual (default): commit the fixes and stop, you run `git push`. auto: push the fixed branch for you."""
    return "auto" if str(cfg.get("push", {}).get("mode", "manual")).lower() == "auto" else "manual"


def remember_reviewed(repo, branch, sha):
    """Record a tip that passed (or was fixed by) the pipeline, so the next push doesn't review it again."""
    spath = state_path(repo_name(repo), branch)
    state = load_state(spath)
    tips = [t for t in state.get("reviewed_tips", []) if t != sha] + [sha]
    state["reviewed_tips"] = tips[-20:]
    save_state(spath, state)


def reviewed_base(repo, branch, base, local_sha):
    """Newest reviewed tip between base and local_sha, if any: only commits after it need a review."""
    for tip in reversed(load_state(state_path(repo_name(repo), branch)).get("reviewed_tips", [])):
        if not object_exists(repo, tip):
            continue
        if tip == local_sha or (is_ancestor(repo, tip, local_sha) and is_ancestor(repo, base, tip)):
            return tip
    return None


def push_fixed(repo, push):
    """Push the branch with the fix commit from inside the pre-push hook."""
    args = ["git", "push", push["remote"], f"HEAD:{push['remote_ref']}"]
    if push["remote_sha"] == ZERO:
        args.insert(2, "-u")
    elif push["rewritten"]:
        args.insert(2, f"--force-with-lease={push['remote_ref']}:{push['remote_sha']}")
    say(color(f"  pushing the fixed branch: {' '.join(args[2:])}", "2"))
    # The nested push skips this reviewer (it just ran) but still runs the repo's checks.
    p = subprocess.run(args, cwd=repo, env={**os.environ, "PUSHGUARD_NESTED": "1", "AI_REVIEW_NESTED": "1"}, text=True,
                       stdin=subprocess.DEVNULL, stdout=sys.stderr, stderr=sys.stderr, timeout=1800)
    return p.returncode == 0


def forget_fixed(res):
    spath = state_path(res["name"], res["branch"])
    state = load_state(spath)
    done = {it["id"] for it in res["items"] if is_fixed(it)}
    state["open_findings"] = [f for f in state.get("open_findings", []) if f["id"] not in done]
    save_state(spath, state)


def handle(repo, cfg, res, can_fix, push=None):
    """Show results, fix, decide whether the push may continue. Returns exit code."""
    res["repo"] = str(repo)
    show(res, cfg=cfg)
    need = [it for it in res["items"] if it["need_to_fix"] == "yes" and it["valid"] and not it.get("no_autofix")]
    fcfg = cfg.get("fix", {})
    mode = fcfg.get("mode", "ask")
    if need and can_fix and mode != "off":
        answer = True if mode == "auto" else ask(f"Fix {len(need)} issue(s) now? [y/N] ")
        if answer:
            before_dirty = set(git(repo, "diff", "--name-only").splitlines())
            res["cost"] = round(res["cost"] + stage_fix(repo, cfg, res), 4)
            res["cached"] = False
            show(res, fixed=True, cfg=cfg)
            if set(git(repo, "diff", "--name-only").splitlines()) - before_dirty:
                if not push or fcfg.get("after_fix", "commit") == "stop":
                    say(color("Fixes are in your working tree. Check them with `git diff`, commit, then push again.",
                              "1;33"))
                    return 1
                if str(res.get("post_fix_check", "")).startswith("FAILED"):
                    say(color("The repo's checks failed after fixing, so nothing was committed or pushed. "
                              "The fixes are in your working tree: check `git diff`.", "1;31"))
                    return 1
                if blocking(res, cfg):
                    say(color("Some blocking issues could not be fixed automatically (see Resolved above). "
                              "The fixes are in your working tree; nothing was committed or pushed.", "1;31"))
                    return 1
                sha = commit_fixes(repo, res, before_dirty)
                if not sha:
                    say(color("Could not commit the fixes (see above). They are in your working tree.", "1;31"))
                    return 1
                forget_fixed(res)
                say(color(f"Committed the fixes as {sha[:9]} \"fix: address pre-push review findings\".", "1;32"))
                if push_fixed(repo, push):
                    say(color(f"Pushed your commits plus fix commit {sha[:9]} to GitHub.", "1;32"))
                    say(color("Git will now say the original push \"failed\": ignore that, the fixed branch is "
                              "already on GitHub.", "1;33"))
                else:
                    say(color(f"Fix commit {sha[:9]} is ready locally but the push failed (see above). "
                              "Run `git push` again.", "1;31"))
                return 1
    if blocking(res, cfg):
        if ask("Blocking issues above. Push anyway? [y/N] "):
            return 0
        say(color("Push stopped. Fix the issues, or skip once with: PUSHGUARD_SKIP=1 git push", "1;31"))
        return 1
    return 0


def fix_and_commit(repo, cfg, res, can_fix, message):
    """Fix confirmed issues in res and commit them. Returns (exit code or None to continue, new sha or None)."""
    need = [it for it in res["items"] if it["need_to_fix"] == "yes" and it["valid"] and not it.get("no_autofix")
            and not is_fixed(it)]
    fcfg = cfg.get("fix", {})
    mode = fcfg.get("mode", "auto")
    if not need or not can_fix or mode == "off":
        return None, None
    if mode != "auto" and not ask(f"Fix {len(need)} issue(s) now? [y/N] "):
        return None, None
    before_dirty = set(git(repo, "diff", "--name-only").splitlines())
    res["cost"] = round(res["cost"] + stage_fix(repo, cfg, res), 4)
    show(res, fixed=True, cfg=cfg)
    if not set(git(repo, "diff", "--name-only").splitlines()) - before_dirty:
        return None, None
    if fcfg.get("after_fix", "commit") == "stop":
        say(color("Fixes are in your working tree (fix.after_fix is \"stop\"). Check them with `git diff`, "
                  "commit, then push again.", "1;33"))
        return 1, None
    if str(res.get("post_fix_check", "")).startswith("FAILED"):
        say(color("The repo's checks failed after fixing, so nothing was committed or pushed. "
                  "The fixes are in your working tree: check `git diff`.", "1;31"))
        return 1, None
    if str(res.get("post_fix_check", "")).startswith("none") and not fcfg.get("commit_without_check", False):
        say(color("This repo has no lint/type check pushguard could run, so the fixes were not committed. "
                  "They are in your working tree: check `git diff`, commit, then push again. "
                  "(Set fix.post_fix_command to the repo's check to have fixes committed for you.)", "1;33"))
        return 1, None
    sha = commit_fixes(repo, res, before_dirty, message)
    if not sha:
        say(color("Could not commit the fixes (see above). They are in your working tree.", "1;31"))
        return 1, None
    forget_fixed(res)
    say(color(f"Committed the fixes as {sha[:9]} \"{message}\".", "1;32"))
    return None, sha


def gate(res, cfg, what):
    if not blocking(res, cfg):
        return None
    if ask(f"Blocking {what} issues above could not be fixed. Push anyway? [y/N] "):
        return None
    say(color("Push stopped. Fix the issues, or skip once with: PUSHGUARD_SKIP=1 git push", "1;31"))
    return 1


def run_push_pipeline(repo, cfg, base, local_sha, mode, branch, push, can_fix):
    """Phase 1 review: scanners -> Claude review -> verify -> fix and commit.
    Phase 2 push: push.mode manual stops after committing fixes; auto pushes the fixed branch. Then watch CodeRabbit."""
    head, commits = local_sha, []
    say(color(f"━━ Phase 1/2 · code review · {base[:9]}..{head[:9]}", "1"))
    res = stage_review(repo, cfg, base, head, mode, branch)
    if res:
        res["repo"] = str(repo)
        show(res, cfg=cfg)
        code, sha = fix_and_commit(repo, cfg, res, can_fix and head == git(repo, "rev-parse", "HEAD"),
                                   "fix: address pre-push review findings")
        if code:
            return code
        if sha:
            head = sha
            commits.append(sha)
        code = gate(res, cfg, "review")
        if code:
            return code
    say(color("━━ Phase 2/2 · push", "1"))
    remember_reviewed(repo, branch, head)
    if not commits:
        start_coderabbit_watch(repo, cfg, push, local_sha, branch)
        return 0  # nothing changed: git continues with your push
    shas = ", ".join(c[:9] for c in commits)
    if push_mode(cfg) == "manual":
        say(color(f"Added {len(commits)} fix commit(s) on top of your branch ({shas}). Nothing was pushed "
                  "(push.mode is \"manual\").", "1;32"))
        say(color(f"Check them with `git show {commits[-1][:9]}`, then run `git push` yourself. That push skips "
                  "the review, because these commits were just reviewed.", "1;33"))
        say(color("Git will now say \"failed to push\": that is pushguard stopping the push on purpose.", "2"))
        return 1
    if push_fixed(repo, push):
        say(color(f"Pushed your commits plus {len(commits)} fix commit(s) ({shas}).", "1;32"))
        say(color("Git will now say the original push \"failed\": ignore that, the fixed branch is already on "
                  "GitHub.", "1;33"))
        start_coderabbit_watch(repo, cfg, push, head, branch)
    else:
        say(color("The fix commits are ready locally but the push failed (see above). Run `git push` again.", "1;31"))
    return 1


# ----------------------------------------------------------------- CodeRabbit watch

def start_coderabbit_watch(repo, cfg, push, sha, branch):
    """Background process: once GitHub has `sha`, wait for CodeRabbit's review of it and notify."""
    cr = cfg.get("coderabbit_watch", {})
    if not cr.get("enabled", True) or not shutil.which("gh"):
        return
    log = STATE_DIR / "coderabbit_watch.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a") as out:
        subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "watch", "--remote", push["remote"],
                          "--branch", branch, "--sha", sha], cwd=repo, stdout=out, stderr=out,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    say(color(f"  CodeRabbit watch started: you get a notification when it reviews {sha[:9]} "
              f"(log: {log}).", "2"))


def notify(title, text):
    say(f"{title}: {text}")
    if shutil.which("osascript"):
        run(["osascript", "-e", f"display notification {json.dumps(text)} with title {json.dumps(title)}"],
            check=False)


CR_SEV = re.compile(r"(Critical|Major|Minor|Trivial)\b")


def summarize_coderabbit(repo, slug, pr, sha, branch, reviews):
    ids = {r["id"] for r in reviews}
    # The PR comments list carries line numbers; the per-review list does not.
    raw = run(["gh", "api", f"repos/{slug}/pulls/{pr}/comments", "--paginate", "-q", ".[]"], check=False).stdout
    comments = [c for c in (json.loads(x) for x in raw.splitlines() if x.strip())
                if c.get("pull_request_review_id") in ids and not c.get("in_reply_to_id")]
    sev, rows = {}, ["| S.No. | Issue | Severity |", "|---|---|---|"]
    for i, c in enumerate(comments, 1):
        body = c.get("body", "")
        m_sev = CR_SEV.search(body[:400])
        k = m_sev.group(1) if m_sev else "?"
        sev[k] = sev.get(k, 0) + 1
        title = next((ln.strip().strip("*_ ") for ln in body.splitlines()
                      if ln.strip().startswith("**") and "<" not in ln and len(ln.strip()) > 6), "")[:120]
        rows.append(f"| {i} | `{c.get('path')}:{c.get('line') or c.get('original_line') or '?'}` "
                    f"{title.replace('|', '/')} | {k} |")
    path = REPORT_DIR / repo_name(repo) / re.sub(r"[^A-Za-z0-9._-]", "_", branch) / f"{sha[:12]}.coderabbit.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# CodeRabbit on PR #{pr} at {sha[:12]}\n\n" + "\n".join(rows) + "\n")
    return path, len(comments), ", ".join(f"{k} {v}" for k, v in sev.items()) or "no inline comments"


def cmd_watch(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    cr = cfg.get("coderabbit_watch", {})
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", git(repo, "remote", "get-url", args.remote, check=False))
    if not m:
        return 0
    slug = m.group(1)
    deadline = time.time() + 600
    while time.time() < deadline:  # wait for the push to land
        out = git(repo, "ls-remote", args.remote, f"refs/heads/{args.branch}", check=False)
        if out.split()[:1] == [args.sha]:
            break
        time.sleep(10)
    else:
        return 0
    pr = run(["gh", "pr", "list", "--repo", slug, "--head", args.branch, "--state", "open", "--json", "number",
              "-q", ".[0].number"], check=False).stdout.strip()
    if not pr:
        notify("CodeRabbit", f"No open PR for {args.branch} yet, so CodeRabbit has nothing to review.")
        return 0
    deadline = time.time() + 60 * cr.get("timeout_minutes", 30)
    while time.time() < deadline:
        time.sleep(60)
        reviews = json.loads(run(["gh", "api", f"repos/{slug}/pulls/{pr}/reviews", "--paginate"],
                                 check=False).stdout or "[]")
        mine = [r for r in reviews if "coderabbit" in r["user"]["login"] and r.get("commit_id") == args.sha]
        if not mine:
            issue = run(["gh", "api", f"repos/{slug}/issues/{pr}/comments", "--paginate", "-q",
                         '.[]|select(.user.login|test("coderabbit"))|.body'], check=False).stdout
            if re.search(r"Review limit reached|Reviews paused|Review skipped", issue[-4000:]):
                notify("CodeRabbit", f"PR #{pr}: CodeRabbit did not review (limit, paused or skipped). "
                                     "The local review is your only review for this push.")
                return 0
            continue
        path, n, summary = summarize_coderabbit(repo, slug, pr, args.sha, args.branch, mine)
        notify("CodeRabbit", f"PR #{pr}: {n} comment(s) on {args.sha[:9]} ({summary}). Report: {path.name}")
        return 0
    notify("CodeRabbit", f"PR #{pr}: no CodeRabbit review of {args.sha[:9]} after "
                         f"{cr.get('timeout_minutes', 30)} min.")
    return 0


# ----------------------------------------------------------------- plain git hook

HOOK_MARK = "# pushguard pre-push hook"
OLD_HOOK_MARK = "# ai-reviewer pre-push hook"


def cmd_install_hook(args, cfg):
    """Only needed when the global hook is not installed: add a pre-push hook to this repo that runs
    pushguard and then any pre-push hook the repo already had (kept as pre-push.before-pushguard)."""
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    local_path = git(repo, "config", "--local", "--get", "core.hooksPath", check=False)
    if local_path:
        say(f"{repo.name} sets its own hooks folder ({local_path}, for example husky), so the global pushguard "
            f"hook is skipped there. Add this line to its pre-push hook:\n"
            f"  /usr/bin/env python3 \"{Path(__file__).resolve()}\" hook \"$@\" || exit 1")
        return 0
    hooks = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")) / "hooks"
    hook = hooks / "pre-push"
    if hook.exists() and (HOOK_MARK in hook.read_text() or OLD_HOOK_MARK in hook.read_text()):
        say(f"Already installed in {repo.name}.")
        return 0
    old = hooks / "pre-push.before-pushguard"
    if hook.exists():
        hook.rename(old)
    hook.write_text(f"""#!/bin/sh
{HOOK_MARK} (remove with: pushguard uninstall-hook)
input=$(cat)
if [ "${{PUSHGUARD_SKIP:-${{AI_REVIEW_SKIP:-0}}}}" != "1" ] && [ "${{PUSHGUARD_NESTED:-0}}" != "1" ]; then
  printf '%s\\n' "$input" | /usr/bin/env python3 "{Path(__file__).resolve()}" hook "$@" || exit 1
fi
if [ -x "$(dirname "$0")/pre-push.before-pushguard" ]; then
  printf '%s\\n' "$input" | "$(dirname "$0")/pre-push.before-pushguard" "$@" || exit 1
fi
""")
    hook.chmod(0o755)
    names = cfg.get("enabled_repos", [])
    say(f"Installed in {repo.name}." + ("" if "*" in names or repo.name in names else
        f" Add \"{repo.name}\" (or \"*\") to enabled_repos in config.json to switch it on."))
    return 0


def cmd_uninstall_hook(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    hooks = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")) / "hooks"
    hook, old = hooks / "pre-push", hooks / "pre-push.before-pushguard"
    if hook.exists() and (HOOK_MARK in hook.read_text() or OLD_HOOK_MARK in hook.read_text()):
        hook.unlink()
        if old.exists():
            old.rename(hook)
        say(f"Removed from {repo.name}.")
    else:
        say(f"No pushguard hook in {repo.name}.")
    return 0


# ----------------------------------------------------------------- reports

def cmd_report(args, cfg):
    """Open the newest report for this repo and branch (or list where they are)."""
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    folder = REPORT_DIR / repo_name(repo) / re.sub(r"[^A-Za-z0-9._-]", "_", branch)
    files = sorted(folder.glob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True) if folder.exists() else []
    if not files:
        say(f"No reports yet for {repo_name(repo)} / {branch}. They are saved in {REPORT_DIR}/<repo>/<branch>/.")
        return 0
    say(f"Reports for {branch} (newest first), in {folder}:")
    for f in files[:10]:
        kind = "CodeRabbit" if f.name.endswith(".coderabbit.md") else "code review"
        say(f"  {time.strftime('%Y-%m-%d %H:%M', time.localtime(f.stat().st_mtime))}  {kind:<12} {f.name}")
    if shutil.which("open"):
        run(["open", str(files[0])], check=False)
        say(f"Opened {files[0].name}.")
    return 0


# ----------------------------------------------------------------- on / off

DISABLED_FLAG = HOME_DIR / ".disabled"


def cmd_toggle(args, cfg):
    if args.cmd == "off":
        DISABLED_FLAG.write_text("disabled\n")
        say("pushguard is OFF: git push runs only the repo's own checks. Turn it back on with: pushguard on")
    elif args.cmd == "on":
        if DISABLED_FLAG.exists():
            DISABLED_FLAG.unlink()
        say("pushguard is ON for: " + ", ".join(cfg.get("enabled_repos", [])) + ".")
    else:
        hooks_path = run(["git", "config", "--global", "--get", "core.hooksPath"], check=False).stdout.strip()
        hooked = Path(hooks_path).expanduser().resolve() == (HOME_DIR / "hooks").resolve() if hooks_path else False
        say(f"pushguard: {'OFF (pushguard on to enable)' if DISABLED_FLAG.exists() else 'ON'}; "
            f"hook {'installed for every repo' if hooked else 'NOT installed globally (run ./install.sh)'}; "
            f"fix.mode {cfg.get('fix', {}).get('mode')}, after_fix {cfg.get('fix', {}).get('after_fix')}, "
            f"push.mode {push_mode(cfg)}")
    return 0


# ----------------------------------------------------------------- commands

def cmd_hook(args, cfg):
    if DISABLED_FLAG.exists():
        return 0
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    if not repo_enabled(repo, cfg):
        return 0
    default_branch = cfg["default_branch"] = detect_default_branch(repo, cfg)
    head_now = git(repo, "rev-parse", "HEAD")
    status = 0
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        if local_sha == ZERO or not local_ref.startswith("refs/heads/") or local_sha == remote_sha:
            continue
        base, mode = plan_hook_range(repo, local_sha, remote_sha, default_branch)
        push = {"remote": args.remote or "origin", "remote_ref": remote_ref, "remote_sha": remote_sha,
                "rewritten": mode.startswith("full (history")}
        branch = local_ref[len("refs/heads/"):]
        seen = reviewed_base(repo, branch, base, local_sha)
        if seen == local_sha:
            say(color(f"pushguard: {local_sha[:9]} was already reviewed, pushing without a new review.", "2"))
            start_coderabbit_watch(repo, cfg, push, local_sha, branch)
            continue
        if seen:
            base, mode = seen, mode + ", new commits since the last review"
        try:
            if run_push_pipeline(repo, cfg, base, local_sha, mode, branch, push,
                                 can_fix=(local_sha == head_now)) != 0:
                status = 1
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            say(color(f"pushguard could not finish: {exc}", "33"))
            if not cfg.get("fail_open", True):
                status = 1
    return status


def cmd_review(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    head = git(repo, "rev-parse", args.head or "HEAD")
    branch = args.branch or git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    cfg["default_branch"] = detect_default_branch(repo, cfg)
    base, mode = plan_manual_range(repo, head, cfg["default_branch"], args.base, args.full)
    res = stage_review(repo, cfg, base, head, mode, branch, use_cache=not args.no_cache)
    if res is None:
        return 0
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(res, indent=1))
    if args.fix:
        cfg.setdefault("fix", {})["mode"] = "auto"
    elif not args.json_out:
        cfg.setdefault("fix", {})["mode"] = cfg.get("fix", {}).get("mode", "ask")
    if args.json_out:
        res["repo"] = str(repo)
        show(res, cfg=cfg)
        return 0
    handle(repo, cfg, res, can_fix=(head == git(repo, "rev-parse", "HEAD")))
    return 0


def merge(base, over):
    for k, v in over.items():
        base[k] = merge(base.get(k, {}), v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return base


def load_config():
    """config.json (shared defaults) with config.local.json (yours, not in git) on top."""
    cfg = json.loads(CONFIG_PATH.read_text())
    local = HOME_DIR / "config.local.json"
    if local.exists():
        cfg = merge(cfg, json.loads(local.read_text()))
    return cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hook")
    h.add_argument("remote", nargs="?")
    h.add_argument("url", nargs="?")
    r = sub.add_parser("review")
    r.add_argument("--base", help="review against this ref")
    r.add_argument("--full", action="store_true", help="review the whole branch against main")
    r.add_argument("--fix", action="store_true", help="fix confirmed issues without asking")
    r.add_argument("--head", help=argparse.SUPPRESS)
    r.add_argument("--branch", help=argparse.SUPPRESS)
    r.add_argument("--no-cache", action="store_true", help=argparse.SUPPRESS)
    r.add_argument("--json-out", help=argparse.SUPPRESS)
    r.add_argument("--default-branch", help=argparse.SUPPRESS)
    w = sub.add_parser("watch", help=argparse.SUPPRESS)
    w.add_argument("--remote")
    w.add_argument("--branch")
    w.add_argument("--sha")
    sub.add_parser("report", help="open the newest report for this branch")
    sub.add_parser("install-hook", help="add the hook to this repo only (when the global hook is not used)")
    sub.add_parser("uninstall-hook", help="remove that hook from this repo")
    for name in ("on", "off", "status"):
        sub.add_parser(name, help=f"turn the reviewer {name}" if name != "status" else "show whether it is on")
    argv = sys.argv[1:]
    if not argv or argv[0].startswith("-"):
        argv = ["review"] + argv  # plain `pushguard` or `pushguard --full` means review
    if len(argv) >= 2 and argv[0] == "review" and argv[1] in ("on", "off", "status", "install-hook", "uninstall-hook", "report"):
        argv = argv[1:]  # the old ai-review alias adds "review"
    args = parser.parse_args(argv)
    cfg = load_config()
    if getattr(args, "default_branch", None):
        cfg["default_branch"] = args.default_branch
    try:
        if args.cmd == "report":
            return cmd_report(args, cfg)
        if args.cmd == "install-hook":
            return cmd_install_hook(args, cfg)
        if args.cmd == "uninstall-hook":
            return cmd_uninstall_hook(args, cfg)
        if args.cmd in ("on", "off", "status"):
            return cmd_toggle(args, cfg)
        if args.cmd == "watch":
            return cmd_watch(args, cfg)
        return cmd_hook(args, cfg) if args.cmd == "hook" else cmd_review(args, cfg)
    except Exception as exc:  # never break a push because the reviewer itself crashed
        say(color(f"pushguard skipped: {exc}", "33"))
        return 0 if cfg.get("fail_open", True) else 1


if __name__ == "__main__":
    sys.exit(main())
