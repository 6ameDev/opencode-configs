#!/usr/bin/env python3
"""
opencode-audit: evidence-based audit of shell-command usage across OpenCode
session history.

Copies the OpenCode database with the SQLite backup API (never a raw file copy
while the service is writing), extracts every shell tool call recorded in
session transcripts, classifies each command into buckets, and compares the
result against the currently effective permission rules so every suggestion is
a delta: rules already in effect are never re-proposed.

Buckets:
  safe      - read-only, no network, no secrets exposure (ls, git status, ...)
  caution   - read-only but touches network or exposes environment (curl, env)
  mutating  - changes filesystem, process, or repo state
  unknown   - not confidently placed; queued for human/LLM review

Rule awareness:
  Reads the global config (following symlinks), the project config chain from
  the working directory upward (in OpenCode's merge order), and the saved
  always-allow approvals from the database copy. Implements OpenCode's matching
  semantics (wildcards, bare-command suffix rule, last match wins, deny
  trumps). Coverage, candidates, flips, and quiet-rule flags are all computed
  against that rule set.

Stdlib only. No third-party dependencies, nothing to install.

Usage (from this skill's directory, or via the dobby-activated global path):
  python3 scripts/opencode-audit.py                      # last 7 days (default)
  python3 scripts/opencode-audit.py --days 30            # last 30 days
  python3 scripts/opencode-audit.py --all                 # full history
  python3 scripts/opencode-audit.py --since 2026-11-01 --until 2026-11-30
  python3 scripts/opencode-audit.py --project desky --days 14
  python3 scripts/opencode-audit.py --db /path/to/opencode.db --out /tmp/audit-check
  python3 scripts/opencode-audit.py --out ~/.opencode-audit \
      --since-file ~/.opencode-audit/last-applied

Window precedence: explicit --all / --since outrank everything; then
--since-file (window from the ISO timestamp in that marker file, falling
back to the full history when the file is missing, empty, or unparseable);
then --days.

Output (default ~/.opencode-audit, the same home the weekly automation
writes to; override with --out):
  opencode-audit-report.md        human-readable report
  opencode-audit-aggregates.json  full aggregates for further tooling
  pending-rules.jsonc             recommendations with evidence, nothing
                                  applied automatically; paste-ready allows
                                  and asks, flips flagged for narrowing
"""

import argparse
import datetime
import fnmatch
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

DEFAULT_DB = Path.home() / ".local/share/opencode/opencode.db"

REJECTION_MARKER = "rejected permission"

# ---------------------------------------------------------------------------
# Classification seed tables
#
# Deliberately conservative: anything not confidently placed lands in
# `unknown` and is surfaced for review instead of being guessed.
# Refine these tables as audits reveal real usage patterns.
# ---------------------------------------------------------------------------

SAFE_READ_ONLY = {
    "ls", "cat", "head", "tail", "wc", "pwd", "echo", "date", "uname",
    "whoami", "hostname", "which", "type", "file", "stat", "du", "df",
    "tree", "rg", "grep", "find", "fd", "jq", "sort", "uniq", "cut",
    "tr", "column", "basename", "dirname", "realpath", "readlink",
    "less", "more", "man", "sed", "awk", "cd", "bat", "exa", "eza",
    "diff", "cmp", "od", "base64", "printf", "sleep", "true", "lsof",
    "test", "git", "[", "[[",  # git subcommands are resolved via GIT_* tables below
}

CAUTION_READ_ONLY = {
    "curl", "wget", "ping", "dig", "nslookup", "traceroute", "ssh",
    "printenv", "env", "history", "open", "xdg-open", "git-remote",
}

MUTATING = {
    "rm", "rmdir", "mkdir", "touch", "cp", "mv", "ln", "tee", "chmod",
    "chown", "chgrp", "kill", "pkill", "truncate", "dd", "rsync", "scp",
    "sftp", "mount", "umount", "shutdown", "reboot", "defaults", "npm-run",
}

# Tools that execute arbitrary or opaque code: always queued for review.
EXPLICIT_UNKNOWN = {
    "python", "python3", "node", "bun", "deno", "ruby", "perl", "uvx",
    "npx", "sh", "bash", "zsh", "eval", "source", "sqlite3", "psql",
    "terraform", "ansible", "docker", "kubectl", "aws", "gh", "make",
    "opencode", "osascript",
}

# Tools classified by subcommand: `git status` vs `git push`.
MULTI_SUB_TOOLS = {"git", "npm", "pnpm", "bun", "yarn", "pip", "pip3",
                   "brew", "cargo"}

GIT_SAFE = {
    "status", "diff", "log", "show", "branch", "ls-files", "grep",
    "rev-parse", "blame", "describe", "shortlog", "reflog", "name-rev",
    "ls-remote", "whatchanged", "ls-tree", "check-ignore", "cat-file",
}
GIT_CAUTION = {"remote", "config", "var"}
GIT_MUTATING = {
    "add", "commit", "push", "pull", "fetch", "checkout", "switch",
    "reset", "restore", "clean", "stash", "merge", "rebase",
    "cherry-pick", "tag", "init", "clone", "apply", "am", "worktree",
    "submodule", "bisect", "rm", "mv",
}

NPM_SAFE = {"view", "list", "ls", "outdated", "search", "info", "version", "whoami"}
NPM_MUTATING = {"install", "i", "add", "update", "uninstall", "remove", "publish",
                "link", "unlink", "ci", "dedupe", "cache"}
PIP_SAFE = {"list", "show", "freeze", "index"}
PIP_MUTATING = {"install", "uninstall", "wheel"}
BREW_SAFE = {"info", "list", "ls", "search", "outdated", "desc", "uses", "doctor"}
BREW_MUTATING = {"install", "uninstall", "upgrade", "update", "cleanup",
                "reinstall", "tap", "untap", "link", "unlink", "services",
                "autoremove", "pin", "unpin"}
CARGO_SAFE = {"search", "info", "tree", "metadata"}
CARGO_MUTATING = {"build", "run", "install", "update", "add", "remove",
                  "publish", "test", "bench"}

SUB_TABLES = {
    "git": (GIT_SAFE, GIT_CAUTION, GIT_MUTATING),
    "npm": (NPM_SAFE, set(), NPM_MUTATING),
    "pnpm": (NPM_SAFE, set(), NPM_MUTATING),
    "bun": (NPM_SAFE, set(), NPM_MUTATING),
    "yarn": (NPM_SAFE, set(), NPM_MUTATING),
    "pip": (PIP_SAFE, set(), PIP_MUTATING),
    "pip3": (PIP_SAFE, set(), PIP_MUTATING),
    "brew": (BREW_SAFE, set(), BREW_MUTATING),
    "cargo": (CARGO_SAFE, set(), CARGO_MUTATING),
}

BUCKET_ORDER = {"safe": 0, "caution": 1, "unknown": 2, "mutating": 3}
BUCKETS = ["safe", "caution", "unknown", "mutating"]

# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9_-]{10,}"), "[REDACTED-KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED-TOKEN]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED-AWSKEY]"),
    (re.compile(r"xox[abprs]-[A-Za-z0-9-]+"), "[REDACTED-SLACK]"),
    (re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[=:]\s*\S+"),
     r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "[REDACTED-HEX]"),
    (re.compile(r"\b[A-Za-z0-9+]{40,}={0,2}\b"), "[REDACTED-B64]"),
]


def redact(text):
    for pattern, repl in SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


# ---------------------------------------------------------------------------
# Command decomposition and classification
# ---------------------------------------------------------------------------

def split_segments(command):
    """Split a command on top-level separators, respecting quotes.

    Heredoc-aware: once a top-level << marker appears, the rest of the
    command is stdin data, not shell syntax, so no further splitting
    happens (script bodies routinely contain ; | && that are not shell).
    """
    segments, buf, quote = [], [], None
    heredoc = False
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            if ch == quote:
                quote = None
            buf.append(ch)
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif heredoc:
            buf.append(ch)
        elif command.startswith("<<", i):
            heredoc = True
            buf.append(ch)
        elif command.startswith("&&", i):
            segments.append("".join(buf)); buf = []; i += 1
        elif command.startswith("||", i):
            segments.append("".join(buf)); buf = []; i += 1
        elif ch in ("|", ";"):
            segments.append("".join(buf)); buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        segments.append("".join(buf))
    return [s.strip() for s in segments if s.strip()]


def strip_quotes(segment):
    """Remove quoted spans so detection only sees real shell syntax."""
    out, quote = [], None
    for ch in segment:
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        out.append(ch)
    return "".join(out)


REDIRECT_RE = re.compile(r"(?:^|[\s;|&])(?:\d)?>{1,2}(?![>])")
ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
CONTROL_PREFIXES = {"do", "then", "else", "!", "{", "}"}


def segment_head(segment):
    """First meaningful token of a segment, skipping env-var and control prefixes."""
    tokens = segment.split()
    idx = 0
    while idx < len(tokens) and (
            ENV_PREFIX_RE.match(tokens[idx]) or tokens[idx] in CONTROL_PREFIXES):
        idx += 1
    if idx >= len(tokens):
        return None, []
    return tokens[idx], tokens[idx + 1:]


def find_subcommand(args):
    for tok in args:
        if not tok.startswith("-"):
            return tok
    return None


def classify_segment(segment, _depth=0):
    """Return (bucket, label) for one command segment."""
    if _depth > 5:
        return "unknown", "(deep-nest)"
    if REDIRECT_RE.search(strip_quotes(segment)):
        return "mutating", "redirect"

    head, args = segment_head(segment)
    if head is None:
        return "safe", "(assign)"

    lowered = head.lower()

    # Command substitution and backticks are opaque: queue for review.
    if lowered.startswith("$(") or lowered.startswith("`"):
        return "unknown", "cmd-substitution"

    # sudo: classify the wrapped command, one notch more cautious.
    if lowered == "sudo":
        inner_head, inner_args = segment_head(" ".join(args))
        if inner_head and inner_head.lower() != "sudo":
            bucket, _ = classify_segment(" ".join([inner_head] + inner_args),
                                         _depth=_depth + 1)
            if BUCKET_ORDER[bucket] < BUCKET_ORDER["caution"]:
                bucket = "caution"
            return bucket, "sudo " + inner_head.lower()
        return "unknown", "sudo"

    # xargs: classify the command it wraps.
    if lowered == "xargs":
        for i, tok in enumerate(args):
            if tok.startswith("-"):
                continue
            if tok.lower() == "xargs":
                return "unknown", "xargs"
            bucket, _ = classify_segment(" ".join(args[i:]), _depth=_depth + 1)
            return bucket, "xargs " + tok
        return "unknown", "xargs"

    # gh: read-heavy network CLI. GET-style api and listing subcommands are
    # caution; api with an explicit write method or trigger is mutating.
    if lowered == "gh":
        sub = find_subcommand(args)
        write_verbs = {"POST", "PUT", "DELETE", "PATCH", "post", "put", "delete", "patch"}
        if sub == "api":
            has_method = "-X" in args or "--method" in args
            if has_method and any(a in write_verbs for a in args):
                return "mutating", "gh api -X"
            return "caution", "gh api"
        if sub == "trigger":
            return "mutating", "gh trigger"
        if sub in {"pr", "run", "repo", "issue", "auth", "release",
                   "workflow", "view", "label", "search", "browse"}:
            return "caution", "gh " + sub
        return "unknown", "gh " + (sub or "")

    # circleci: read-only inspection in practice; triggering builds mutates.
    if lowered == "circleci":
        sub = find_subcommand(args)
        if sub == "trigger":
            return "mutating", "circleci trigger"
        return "caution", "circleci " + (sub or "")

    # sqlite3: read-only only when invoked with -readonly.
    if lowered == "sqlite3":
        if any(a.startswith("-readonly") for a in args):
            return "safe", "sqlite3 -readonly"
        return "unknown", "sqlite3"

    # command -v is a safe lookup.
    if lowered == "command" and ("-v" in args or "-V" in args):
        return "safe", "command -v"

    # Flags that upgrade an otherwise safe command to mutating.
    if lowered == "find" and any(f in args for f in ("-delete", "-exec", "-execdir", "-okdir")):
        return "mutating", "find -exec"
    if lowered == "sed" and any(a.startswith("-i") for a in args):
        return "mutating", "sed -i"
    if lowered == "git" and "branch" in args[:2] and any(
            a in args for a in ("-d", "-D", "-m", "-M")):
        return "mutating", "git branch -d"

    if lowered in EXPLICIT_UNKNOWN:
        return "unknown", lowered

    if lowered in MULTI_SUB_TOOLS:
        probe_args = args
        # git -C <path> changes the repo, not the subcommand: skip the pair.
        if lowered == "git":
            while len(probe_args) >= 2 and probe_args[0] == "-C":
                probe_args = probe_args[2:]
        sub = find_subcommand(probe_args)
        label = lowered if sub is None else lowered + " " + sub
        safe, caution, mutating = SUB_TABLES[lowered]
        if sub is None:
            return "unknown", label
        if sub in mutating:
            return "mutating", label
        if sub in caution:
            return "caution", label
        if sub in safe:
            return "safe", label
        return "unknown", label

    if lowered in CAUTION_READ_ONLY:
        return "caution", lowered
    if lowered in MUTATING:
        return "mutating", lowered
    if lowered in SAFE_READ_ONLY:
        return "safe", lowered
    return "unknown", lowered


CONTROL_HEADS = {"for", "while", "until", "if", "case", "done", "fi", "esac",
                 "elif", "then", "in", "set", "local", "export", "return",
                 "exit", "source"}


def classify_command(command):
    """Return (bucket, labels) for a full command line."""
    labels = []
    for seg in split_segments(command):
        bucket, label = classify_segment(seg)
        first = label.split(" ")[0]
        if label == "(assign)" or first in CONTROL_HEADS:
            continue
        labels.append((bucket, label))
    if not labels:
        return "unknown", []
    bucket = max((b for b, _ in labels), key=lambda b: BUCKET_ORDER[b])
    return bucket, labels


# ---------------------------------------------------------------------------
# Effective-rule loading (config chain + saved approvals)
# ---------------------------------------------------------------------------

def strip_jsonc_comments(text):
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            i += 2
            while i < n and not text.startswith("*/", i):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_trailing_commas(text):
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def load_config_doc(path):
    try:
        text = Path(path).read_text()
        return json.loads(strip_trailing_commas(strip_jsonc_comments(text)))
    except Exception:
        return {}


def global_config_path():
    base = os.environ.get("XDG_CONFIG_HOME")
    base = Path(base) if base else Path.home() / ".config"
    for name in ("opencode.jsonc", "opencode.json"):
        p = base / "opencode" / name
        if p.is_file():
            return p
    return None


def discover_project_chain():
    """Config files from cwd upward, in OpenCode's merge order:
    direct files farthest -> nearest, then .opencode files farthest -> nearest."""
    cwd = Path.cwd()
    dirs = [cwd, *cwd.parents]
    direct, dot = [], []
    for d in dirs:
        for name in ("opencode.jsonc", "opencode.json"):
            if (d / name).is_file():
                direct.append(d / name)
    for d in dirs:
        for name in ("opencode.jsonc", "opencode.json"):
            p = d / ".opencode" / name
            if p.is_file():
                dot.append(p)
    return list(reversed(direct)) + list(reversed(dot))


def collect_shell_rules(doc, source, sink):
    for r in (doc.get("permissions") or []):
        if r.get("action") == "shell":
            sink.append({"resource": r.get("resource", ""),
                         "effect": r.get("effect", "ask"),
                         "source": source})
    build = (doc.get("agents") or {}).get("build") or {}
    for r in (build.get("permissions") or []):
        if r.get("action") == "shell":
            sink.append({"resource": r.get("resource", ""),
                         "effect": r.get("effect", "ask"),
                         "source": source})


def load_effective_rules():
    """Ordered shell rules: base policy, global config, project config."""
    rules = [{"resource": "*", "effect": "allow", "source": "base"}]
    gpath = global_config_path()
    if gpath:
        collect_shell_rules(load_config_doc(gpath), "global config", rules)
    for p in discover_project_chain():
        collect_shell_rules(load_config_doc(p), "project config", rules)
    for i, r in enumerate(rules):
        r["index"] = i
    return rules


class RuleEngine:
    """Approximates OpenCode's permission resolution for shell commands."""

    def __init__(self, config_rules, saved_rules):
        self.config_rules = config_rules
        self.saved_rules = saved_rules
        self._cache = {}

    def pattern(self, resource):
        pat = self._cache.get(resource)
        if pat is None:
            if resource.endswith(" *"):
                # a pattern ending in " *" also matches the bare command
                pat = re.compile(fnmatch.translate(resource) + "|" +
                                 fnmatch.translate(resource[:-2]))
            else:
                pat = re.compile(fnmatch.translate(resource))
            self._cache[resource] = pat
        return pat

    def matches(self, resource, text):
        try:
            return self.pattern(resource).match(text) is not None
        except re.error:
            return False

    def resolve(self, text, directory):
        """Return (effect, rule) for one command segment."""
        hits = []
        for rule in self.config_rules:
            if self.matches(rule["resource"], text):
                hits.append(rule)
        for srule in self.saved_rules:
            dirs = srule.get("dirs")
            if dirs:
                ok = any(directory == d or directory.startswith(d.rstrip("/") + "/")
                         for d in dirs)
                if not ok:
                    continue
            if self.matches(srule["resource"], text):
                hits.append(srule)
        denies = [r for r in hits if r["effect"] == "deny"]
        if denies:
            return "deny", denies[-1]
        if hits:
            return hits[-1]["effect"], hits[-1]
        return "allow", None  # base policy allows unmatched actions


GUARDRAIL_MARKERS = ["delete", "exec", "okdir", "in-place", "-i", "-D", "-M",
                     "-f", "-F", "follow", "POST", "PUT", "PATCH", "DELETE",
                     "autofix", "rewrite"]


# ---------------------------------------------------------------------------
# Database access
# ---------------------------------------------------------------------------

def open_source_readonly(db_path):
    uri = "file:{}?mode=ro".format(str(db_path).replace("?", "%3f"))
    return sqlite3.connect(uri, uri=True)


def make_safe_copy(db_path):
    """Point-in-time copy of the database via SQLite's backup API."""
    if not db_path.exists():
        sys.exit("error: database not found: {}".format(db_path))
    workdir = Path(tempfile.mkdtemp(prefix="opencode-audit-"))
    copy_path = workdir / "audit-copy.db"
    src = open_source_readonly(db_path)
    dst = sqlite3.connect(str(copy_path))
    print("copying database via backup API (~{} MB)...".format(
        db_path.stat().st_size // (1024 * 1024)), flush=True)
    src.backup(dst)
    src.close()
    dst.close()
    return copy_path, workdir


EXTRACT_SQL = """
SELECT m.time_created,
       s.directory,
       s.agent,
       s.model,
       json_extract(je.value, '$.state.input.command')  AS command,
       json_extract(je.value, '$.state.input.workdir') AS workdir,
       json_extract(je.value, '$.state.status')        AS status,
       json_extract(je.value, '$.state.error')         AS error
FROM session_message m, session_v2 s, json_each(m.data, '$.content') je
WHERE m.session_id = s.id
  AND m.time_created >= ? AND m.time_created <= ?
  AND json_extract(je.value, '$.type') = 'tool'
  AND json_extract(je.value, '$.name') IN ('shell', 'bash')
  AND json_extract(je.value, '$.state.input.command') IS NOT NULL
"""

SAVED_RULES_SQL = """
SELECT p.action, p.resource, p.project_id, pd.directory
FROM permission p
LEFT JOIN project_directory pd ON pd.project_id = p.project_id
WHERE p.action = 'shell'
"""


def fetch_rows(copy_path, since_ms, until_ms):
    conn = sqlite3.connect("file:{}?mode=ro".format(copy_path), uri=True)
    try:
        conn.execute("SELECT json_extract('{}','$.a')").fetchone()
    except sqlite3.OperationalError:
        conn.close()
        sys.exit("error: this SQLite build lacks JSON functions; "
                 "OpenCode's database requires them")
    rows = conn.execute(EXTRACT_SQL, (since_ms, until_ms)).fetchall()
    saved_rows = conn.execute(SAVED_RULES_SQL).fetchall()
    conn.close()

    saved = {}
    for action, resource, project_id, directory in saved_rows:
        entry = saved.setdefault(resource, {"resource": resource,
                                            "dirs": set(),
                                            "projects": set()})
        entry["projects"].add(project_id)
        if directory:
            entry["dirs"].add(directory)
    saved_rules = []
    for i, entry in enumerate(saved.values()):
        saved_rules.append({"index": 1000000 + i,
                            "resource": entry["resource"],
                            "effect": "allow",
                            "source": "saved approval",
                            "dirs": entry["dirs"],
                            "projects": len(entry["projects"])})
    return rows, saved_rules


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------

class Aggregates:
    def __init__(self):
        self.commands = 0
        self.executed = 0
        self.rejected = 0
        self.errored = 0
        self.other_status = 0
        # rule resolution outcomes, at command level
        self.covered_commands = 0
        self.ask_commands = 0
        self.deny_commands = 0
        self.bucket_counts = Counter()
        self.label_counts = Counter()          # (bucket, label) -> count
        self.label_rejects = Counter()         # label -> rejected commands
        self.label_unresolved = Counter()      # safe label -> ask segments
        self.reject_labels = Counter()
        self.projects = Counter()
        self.agents = Counter()
        self.agent_bucket = defaultdict(Counter)
        self.samples = defaultdict(list)       # label -> redacted samples
        # per-config-rule stats (keyed by rule index)
        self.rule_matched = Counter()
        self.rule_resolved_ask = Counter()
        self.rule_resolved_deny = Counter()
        self.rule_rejected = Counter()


def absorb(row, agg, engine, sample_limit=3):
    (_ts, directory, agent, _model, command, _workdir, status, error) = row
    agg.commands += 1

    rejected = bool(error and REJECTION_MARKER in error)
    if status == "completed":
        agg.executed += 1
    elif rejected:
        agg.rejected += 1
    elif status == "error":
        agg.errored += 1
    else:
        agg.other_status += 1

    directory = directory or ""
    labels = []
    resolutions = []
    worst_bucket = None
    for seg in split_segments(command or ""):
        eff, rule = engine.resolve(seg, directory)
        resolutions.append(eff)
        if rule is not None and "index" in rule and rule.get("source") != "base":
            idx = rule["index"]
            agg.rule_matched[idx] += 1
            if eff == "ask":
                agg.rule_resolved_ask[idx] += 1
                if rejected:
                    agg.rule_rejected[idx] += 1
            elif eff == "deny":
                agg.rule_resolved_deny[idx] += 1

        bucket, label = classify_segment(seg)
        first = label.split(" ")[0]
        if label == "(assign)" or first in CONTROL_HEADS:
            continue
        labels.append((bucket, label))
        if worst_bucket is None or BUCKET_ORDER[bucket] > BUCKET_ORDER[worst_bucket]:
            worst_bucket = bucket
        agg.label_counts[(bucket, label)] += 1
        if eff == "ask":
            agg.label_unresolved[label] += 1
        if rejected:
            agg.label_rejects[label] += 1

    if not labels:
        return
    agg.bucket_counts[worst_bucket] += 1

    if "deny" in resolutions:
        agg.deny_commands += 1
    elif "ask" in resolutions:
        agg.ask_commands += 1
    else:
        agg.covered_commands += 1

    proj = directory if directory else "(unknown)"
    agg.projects[proj] += 1
    if agent:
        agg.agents[agent] += 1
        agg.agent_bucket[agent][worst_bucket] += 1

    if rejected:
        head_label = labels[0][1] if labels else "(empty)"
        agg.reject_labels[head_label] += 1

    for _bucket, label in labels:
        if _bucket == "unknown" and len(agg.samples[label]) < sample_limit:
            snippet = redact(" ".join((command or "").split()))[:200]
            if snippet not in agg.samples[label]:
                agg.samples[label].append(snippet)


# ---------------------------------------------------------------------------
# Delta analysis (candidates, flips, quiet rules)
# ---------------------------------------------------------------------------

def config_effect_for_probe(engine, label):
    """Effect the canonical shape of a label resolves to from specific
    config rules alone — the base policy, the broad catch-all, and saved
    approvals are excluded. None means only the baseline covers it."""
    hit = None
    for rule in engine.config_rules:
        if rule["source"] == "base":
            continue
        if rule["resource"] == "*":
            continue
        if engine.matches(rule["resource"], label + " x"):
            hit = rule
    return hit["effect"] if hit else None


def build_candidates(agg, saved_shell, engine, top=15, min_runs=3):
    """Safe-bucket labels that still resolve to ask: the net-new delta.

    A label whose canonical shape already resolves to allow under a live
    config rule is never proposed — that rule is in effect, and the
    unresolved runs are anomalous shapes (env prefixes, redirections)
    the same rule would not cover anyway. A label with rejections in the
    window is never proposed for allow, no matter how frequent.
    """
    out = []
    for (bucket, label), count in agg.label_counts.most_common():
        if bucket != "safe":
            continue
        unresolved = agg.label_unresolved.get(label, 0)
        if unresolved < min_runs:
            continue
        if agg.label_rejects.get(label, 0) > 0:
            continue
        if config_effect_for_probe(engine, label) == "allow":
            continue
        out.append({
            "resource": label + " *",
            "ask_runs": unresolved,
            "total_runs": count,
            "rejected": agg.label_rejects.get(label, 0),
            "already_saved_rule": label in saved_shell,
        })
        if top is not None and len(out) >= top:
            break
    return out


def build_flips(agg, config_rules, top=12):
    """Specific ask rules that only ever saw approvals: candidates for a
    narrower allow placed after the ask. Rules with rejections never
    qualify — guardrails earn their keeps."""
    out = []
    for rule in config_rules:
        if rule["source"] == "base":
            continue
        idx = rule["index"]
        resolved = agg.rule_resolved_ask.get(idx, 0)
        if resolved < 1:
            continue
        if agg.rule_rejected.get(idx, 0) > 0:
            continue
        out.append({
            "resource": rule["resource"],
            "resolved_runs": resolved,
            "rejected": agg.rule_rejected.get(idx, 0),
        })
    out.sort(key=lambda x: -x["resolved_runs"])
    if top is None:
        return out
    return out[:top]


QUEUE_LABEL_EXCLUDES = {"redirect", "cmd-substitution", "(assign)",
                        "(deep-nest)", "sudo"}


def build_asks(agg, engine, saved_shell, min_runs=3):
    """Frequently prompted caution/mutating shapes that no specific rule
    covers: intent-pinning suggestions. Documentation only — the broad
    baseline already asks for unmatched commands; pinning keeps future
    broad allows from silently absorbing the shape."""
    out = []
    for (bucket, label), count in agg.label_counts.most_common():
        if bucket not in ("caution", "mutating"):
            continue
        if label in QUEUE_LABEL_EXCLUDES or label.startswith(("sudo ", "xargs ")):
            continue
        unresolved = agg.label_unresolved.get(label, 0)
        if unresolved < min_runs:
            continue
        if config_effect_for_probe(engine, label) is not None:
            continue  # a specific rule already covers this shape
        if label in saved_shell:
            continue  # a saved approval already handles it
        out.append({"resource": label + " *",
                    "ask_runs": unresolved,
                    "rejections": agg.label_rejects.get(label, 0)})
    return out


def build_quiet(agg, config_rules, engine):
    """Config rules that matched nothing in the window, distinguishing
    cold rules from guardrails and rules shadowed by saved approvals."""
    out = []
    for rule in config_rules:
        if rule["source"] == "base":
            continue
        idx = rule["index"]
        if agg.rule_matched.get(idx, 0) > 0:
            continue
        shadowed = any(s["resource"] == rule["resource"]
                       for s in engine.saved_rules)
        if shadowed:
            note = "shadowed by a saved approval, not cold"
        elif rule["effect"] == "ask" and any(m in rule["resource"]
                                             for m in GUARDRAIL_MARKERS):
            note = "guardrail, expected quiet"
        else:
            note = "no matches in window"
        out.append({"resource": rule["resource"], "effect": rule["effect"],
                    "note": note})
    return out


def build_deny_hits(agg, config_rules):
    out = []
    for rule in config_rules:
        if rule["effect"] != "deny":
            continue
        idx = rule["index"]
        blocked = agg.rule_resolved_deny.get(idx, 0)
        if blocked > 0:
            out.append({"resource": rule["resource"], "blocked": blocked})
    return out


def rule_inventory(config_rules, saved_rules):
    real = [r for r in config_rules if r["source"] != "base"]
    return {
        "config_rules": len(real),
        "by_source": dict(Counter(r["source"] for r in real)),
        "by_effect": dict(Counter(r["effect"] for r in real)),
        "saved_rules": len(saved_rules),
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def iso_local(ms):
    return datetime.datetime.fromtimestamp(ms / 1000).strftime("%Y-%m-%d %H:%M")


def md_table(rows, headers):
    out = ["| " + " | ".join(headers) + " |",
           "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        out.append("| " + " | ".join(str(c) for c in row) + " |")
    return out


def label_table(agg, bucket, top):
    rows = []
    for (b, label), count in agg.label_counts.most_common():
        if b != bucket:
            continue
        rows.append({
            "label": label,
            "count": count,
            "rejected": agg.label_rejects.get(label, 0),
            "ask_runs": agg.label_unresolved.get(label, 0),
        })
        if len(rows) >= top:
            break
    return rows


def write_report(path, meta, agg, engine, candidates, flips, quiet, deny_hits,
                 inventory, unknown, limit_unknown):
    lines = []
    a = lines.append
    a("# OpenCode audit")
    a("")
    a("- **Window:** {} to {}{}".format(
        meta["since"] or "beginning of history",
        meta["until"],
        " ({} days)".format(meta["days"]) if meta["days"] else ""))
    if meta["mode"] == "marker":
        a("- **Window source:** last-applied marker ({})".format(meta["since"]))
    elif meta["mode"] == "marker-missing":
        a("- **Window source:** no readable last-applied marker — full history")
    a("- **Generated:** {}".format(meta["generated"]))
    a("- **Database:** {} (queried a backup-API copy; original untouched)".format(
        meta["db"]))
    a("- **Shell commands in window:** {}".format(agg.commands))
    a("")

    a("## Summary")
    a("")
    a("- **Executed:** {} — rejected: {} — other errors: {} — in-flight/other: {}".format(
        agg.executed, agg.rejected, agg.errored, agg.other_status))
    a("- **Buckets:** safe {} / caution {} / unknown {} / mutating {}".format(
        agg.bucket_counts.get("safe", 0), agg.bucket_counts.get("caution", 0),
        agg.bucket_counts.get("unknown", 0), agg.bucket_counts.get("mutating", 0)))
    coverage = 0
    if agg.commands:
        coverage = round(100.0 * agg.covered_commands / agg.commands, 1)
    a("- **Rule coverage:** {}% of commands already resolve to an existing allow "
      "(covered {} / would-ask {} / deny-blocked {})".format(
          coverage, agg.covered_commands, agg.ask_commands, agg.deny_commands))
    a("")
    a("Executed means the command ran (approved or rule-allowed); the store "
      "does not record once versus always. Rejected is exact: detected in the "
      "tool state error, not by text search.")
    a("")

    a("## Effective rule inventory")
    a("")
    inv = inventory
    a("- **Config rules in effect:** {} — allow {} / ask {} / deny {} "
      "(global {}, project {})".format(
          inv["config_rules"],
          inv["by_effect"].get("allow", 0), inv["by_effect"].get("ask", 0),
          inv["by_effect"].get("deny", 0),
          inv["by_source"].get("global config", 0),
          inv["by_source"].get("project config", 0)))
    a("- **Saved always-allow rules:** {}".format(inv["saved_rules"]))
    a("")
    a("All suggestions below are deltas against this rule set: nothing already "
      "in effect is re-proposed.")
    a("")

    a("## Top commands by bucket")
    a("")
    for bucket in BUCKETS:
        rows = label_table(agg, bucket, 12)
        if not rows:
            continue
        a("### {} ({} commands worst-bucketed here)".format(
            bucket, agg.bucket_counts.get(bucket, 0)))
        a("")
        lines.extend(md_table(
            [(r["label"], r["count"], r["ask_runs"], r["rejected"]) for r in rows],
            ["command", "segment runs", "still asks", "rejected"]))
        a("")

    a("## Net-new candidates (delta)")
    a("")
    a("Safe-bucket commands that still resolve to ask under the current rules, "
      "ranked by prompts they would save. Rules already covering a label never "
      "appear here; already-saved approvals are marked.")
    a("")
    if candidates:
        lines.extend(md_table(
            [(c["resource"], c["ask_runs"], c["total_runs"],
              "yes" if c["already_saved_rule"] else "") for c in candidates],
            ["proposed rule (shell)", "still-ask runs", "total runs", "already saved rule"]))
        a("")
        fresh = [c for c in candidates if not c["already_saved_rule"]]
        if fresh:
            a("Suggested agents.build additions (broad ask stays first, "
              "last match wins; place before any conflicting carve-outs):")
            a("")
            a("```jsonc")
            a('"permissions": [')
            a('  { "action": "shell", "resource": "*", "effect": "ask" },')
            for c in fresh[:8]:
                a('  {{ "action": "shell", "resource": "{}", "effect": "allow" }},'.format(
                    c["resource"]))
            a("]")
            a("```")
    else:
        a("No safe-bucket command still resolves to ask in this window — "
          "the current rule set already covers everything observed.")
    a("")

    a("## Flip candidates (ask rules that only ever saw approvals)")
    a("")
    if flips:
        a("These ask rules fired and the user approved every time. Consider a "
          "narrower allow placed after each, if the shapes are stable:")
        a("")
        lines.extend(md_table(
            [(f["resource"], f["resolved_runs"], f["rejected"]) for f in flips],
            ["ask rule", "resolved runs", "rejected"]))
    else:
        a("No specific ask rule resolved commands in this window.")
    a("")

    a("## Rules with no matches in window")
    a("")
    if quiet:
        lines.extend(md_table(
            [(q["resource"], q["effect"], q["note"]) for q in quiet],
            ["rule", "effect", "note"]))
        a("")
        a("Guardrails are expected to stay quiet. Rules shadowed by a saved\n"
          "approval are live but never resolve — do not prune them. Other\n"
          "non-guardrail allows with no matches are candidates for pruning\n"
          "once they stay cold across several windows.")
    else:
        a("Every configured rule matched at least one command.")
    a("")

    if deny_hits:
        a("## Deny rules doing work")
        a("")
        lines.extend(md_table(
            [(d["resource"], d["blocked"]) for d in deny_hits],
            ["deny rule", "blocked runs"]))
        a("")

    a("## Rejections")
    a("")
    if agg.reject_labels:
        lines.extend(md_table(
            agg.reject_labels.most_common(10),
            ["first command", "rejected runs"]))
    else:
        a("No rejected shell commands in this window.")
    a("")

    a("## Saved always rules currently in effect")
    a("")
    saved = engine.saved_rules
    if saved:
        lines.extend(md_table(
            [(s["resource"], s["projects"]) for s in saved],
            ["resource", "projects"]))
    else:
        a("None saved yet.")
    a("")

    a("## Unknown bucket — review list")
    a("")
    a("These were not confidently classified. This list is sized for a single "
      "LLM review pass: correct the classification, or move genuine "
      "one-offs to caution/mutating.")
    a("")
    if unknown:
        for item in unknown[:limit_unknown]:
            a("- **{}** — {} runs{}".format(
                item["label"], item["count"],
                ", rejected {}".format(item["rejected"]) if item["rejected"] else ""))
            for sample in item["samples"]:
                a("  - `{}`".format(sample))
    else:
        a("Nothing in the unknown bucket for this window.")
    a("")

    a("## Busiest projects and agents")
    a("")
    lines.extend(md_table(agg.projects.most_common(10), ["project directory", "commands"]))
    a("")
    lines.extend(md_table(agg.agents.most_common(8), ["agent", "commands"]))
    a("")

    a("## Method and caveats")
    a("")
    a("- Compound commands are split per segment (&&, ||, pipes, ;) with "
      "quotes respected; the command bucket is the worst segment.")
    a("- Rule resolution approximates OpenCode's evaluator: wildcards, the "
      "bare-command suffix rule, last match wins, and deny trumps. Saved "
      "approvals are scoped to their project directories.")
    a("- Classification is heuristic and intentionally conservative; the "
      "unknown bucket exists so nothing risky is silently allowed.")
    a("- Both tool names, bash (pre-V2 imports) and shell (V2), are matched.")
    a("- Snapshot ages: sessions still open while the audit runs may lag by "
      "minutes.")
    path.write_text("\n".join(lines) + "\n")


def write_json(path, meta, agg, engine, candidates, flips, quiet, deny_hits,
               inventory, unknown, asks):
    payload = {
        "generated_at": meta["generated"],
        "window": {
            "since": meta["since"], "until": meta["until"],
            "mode": meta["mode"], "days": meta["days"],
        },
        "database": {"path": meta["db"]},
        "totals": {
            "commands": agg.commands,
            "executed": agg.executed,
            "rejected": agg.rejected,
            "errored_other": agg.errored,
            "status_other": agg.other_status,
            "buckets": dict(agg.bucket_counts),
            "rule_coverage": {
                "covered": agg.covered_commands,
                "ask": agg.ask_commands,
                "deny": agg.deny_commands,
                "pct": round(100.0 * agg.covered_commands / agg.commands, 1)
                if agg.commands else 0,
            },
        },
        "rule_inventory": inventory,
        "labels": {b: label_table(agg, b, 100) for b in BUCKETS},
        "rejections": dict(agg.reject_labels),
        "projects": dict(agg.projects.most_common(50)),
        "agents": {a: dict(agg.agent_bucket[a]) for a, _ in agg.agents.most_common(20)},
        "saved_rules": [
            {"resource": s["resource"], "projects": s["projects"]}
            for s in engine.saved_rules
        ],
        "candidates": candidates,
        "flip_candidates": flips,
        "ask_candidates": asks,
        "quiet_rules": quiet,
        "deny_hits": deny_hits,
        "unknown_review": unknown,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n")


def write_queue(path, meta, candidates, flips, asks):
    """Paste-ready pending rules with evidence. Nothing here is applied
    automatically; the queue is always the complete unacted set, because
    the marker only advances when the user acts."""
    lines = []
    a = lines.append
    a("// opencode-audit pending rules")
    a("// generated {} — window {} to {}".format(
        meta["generated"],
        meta["since"] or "beginning of history", meta["until"]))
    a("// Script-derived recommendations, nothing applied automatically.")
    a("// Take, edit, or ignore freely; apply through your own config workflow.")
    a("")
    if candidates:
        a("// === allows: safe-bucket, zero rejections, not covered by a live rule ===")
        for c in candidates:
            a('{{ "action": "shell", "resource": "{}", "effect": "allow" }},'
              '  // {} prompt-runs / {} total, 0 rejected'.format(
                  c["resource"], c["ask_runs"], c["total_runs"]))
        a("")
    if flips:
        a("// === flips: ask rules that only ever saw approvals ===")
        a("// Not paste-ready: a flip allow must be NARROWER than its ask and")
        a("// placed after it — craft the narrowed variant in the review pass")
        a("// from the report samples.")
        for f in flips:
            a("// {} — {} resolved runs, 0 rejections".format(
                f["resource"], f["resolved_runs"]))
        a("")
    if asks:
        a("// === asks: intent-pinning for frequently prompted risky shapes ===")
        a("// Documentation only — the broad baseline already asks for these;")
        a("// pinning keeps future broad allows from absorbing the shape.")
        for k in asks:
            a('{{ "action": "shell", "resource": "{}", "effect": "ask" }},'
              '  // {} prompt-runs, {} rejected'.format(
                  k["resource"], k["ask_runs"], k["rejections"]))
        a("")
    if not (candidates or flips or asks):
        a("// Nothing pending this run.")
    path.write_text("\n".join(lines) + "\n")


def notify(title, message):
    """Native macOS notification when osascript exists; silent no-op
    elsewhere. Never fatal."""
    exe = shutil.which("osascript")
    if not exe:
        return
    try:
        subprocess.run(
            [exe, "-e",
             'display notification "{}" with title "{}"'.format(
                 message.replace('"', "'"), title.replace('"', "'"))],
            timeout=10,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def unknown_review(agg, limit):
    items = []
    for (bucket, label), count in agg.label_counts.most_common():
        if bucket != "unknown":
            continue
        items.append({
            "label": label,
            "count": count,
            "rejected": agg.label_rejects.get(label, 0),
            "samples": agg.samples.get(label, []),
        })
        if len(items) >= limit:
            break
    return items


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def read_marker_timestamp(path):
    """Parse the last-applied marker: epoch ms, or None when the file is
    missing, empty, or unparseable. Failing open (None) makes the audit
    cover the full history rather than skip evidence."""
    try:
        text = Path(path).expanduser().read_text().strip()
        if not text:
            return None
        return int(datetime.datetime.fromisoformat(text).timestamp() * 1000)
    except (OSError, ValueError):
        return None


def parse_window(args):
    until = datetime.datetime.now()
    if args.until:
        until = datetime.datetime.fromisoformat(args.until)
    if args.all:
        return 0, int(until.timestamp() * 1000), None, "all"
    if args.since:
        since = datetime.datetime.fromisoformat(args.since)
        days = (until - since).days or None
        return int(since.timestamp() * 1000), int(until.timestamp() * 1000), days, "range"
    if args.since_file:
        marker_ms = read_marker_timestamp(args.since_file)
        if marker_ms is None:
            # No recorded application: nothing has ever been acted on,
            # so everything is in scope.
            return 0, int(until.timestamp() * 1000), None, "marker-missing"
        return marker_ms, int(until.timestamp() * 1000), None, "marker"
    days = args.days
    since = until - datetime.timedelta(days=days)
    return int(since.timestamp() * 1000), int(until.timestamp() * 1000), days, "days"


def main():
    parser = argparse.ArgumentParser(
        prog="opencode-audit",
        description="Audit shell-command usage across OpenCode session history, "
                    "delta-aware against currently configured permission rules.")
    parser.add_argument("--days", type=int, default=7,
                        help="window in days back from now (default: 7)")
    parser.add_argument("--since", help="window start, ISO date (e.g. 2026-11-01)")
    parser.add_argument("--until", help="window end, ISO date (default: now)")
    parser.add_argument("--since-file",
                        help="path to a last-applied marker: the window runs from "
                             "the ISO timestamp in that file; a missing, empty, or "
                             "unparseable file falls back to the full history")
    parser.add_argument("--all", action="store_true",
                        help="analyse the full history (ignores --days/--since)")
    parser.add_argument("--project", help="only sessions whose directory contains this text")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="path to opencode.db")
    parser.add_argument("--out", default=None,
                        help="output directory (default: ~/.opencode-audit, "
                             "the same home the weekly automation writes to)")
    parser.add_argument("--keep-copy", action="store_true",
                        help="keep the temporary database copy for debugging")
    parser.add_argument("--notify", action="store_true",
                        help="post a native macOS notification (osascript) when "
                             "the run completes, with pending counts; silent "
                             "no-op where osascript is absent")
    parser.add_argument("--top", type=int, default=15, help="rows per top-list")
    parser.add_argument("--limit-unknown", type=int, default=60,
                        help="max entries in the unknown review list")
    args = parser.parse_args()

    db_path = Path(args.db).expanduser()
    out_dir = (Path(args.out).expanduser() if args.out
               else Path.home() / ".opencode-audit")
    out_dir.mkdir(parents=True, exist_ok=True)

    since_ms, until_ms, days, mode = parse_window(args)
    generated = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    meta = {
        "generated": generated,
        "since": iso_local(since_ms) if since_ms else None,
        "until": iso_local(until_ms),
        "days": days,
        "mode": mode,
        "db": str(db_path),
    }

    copy_path, workdir = make_safe_copy(db_path)
    try:
        print("extracting shell tool calls...", flush=True)
        rows, saved_rules = fetch_rows(copy_path, since_ms, until_ms)
    finally:
        if args.keep_copy:
            print("keeping copy at {}".format(copy_path))
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    print("loading effective permission rules...", flush=True)
    config_rules = load_effective_rules()
    engine = RuleEngine(config_rules, saved_rules)
    inventory = rule_inventory(config_rules, saved_rules)

    if args.project:
        rows = [r for r in rows if args.project.lower() in (r[1] or "").lower()]

    if not rows:
        print("no shell commands found in this window "
              "({} to {}). Try --all or a wider --days.".format(
                  meta["since"] or "start", meta["until"]))
        return

    agg = Aggregates()
    for row in rows:
        absorb(row, agg, engine)

    saved_shell = {s["resource"].rstrip("* ").strip() for s in saved_rules}
    candidates = build_candidates(agg, saved_shell, engine, top=None)
    flips = build_flips(agg, config_rules, top=None)
    asks = build_asks(agg, engine, saved_shell)
    quiet = build_quiet(agg, config_rules, engine)
    deny_hits = build_deny_hits(agg, config_rules)
    unknown = unknown_review(agg, limit=200)

    write_report(out_dir / "opencode-audit-report.md",
                 meta, agg, engine, candidates[:args.top], flips[:12],
                 quiet, deny_hits, inventory, unknown, args.limit_unknown)
    write_json(out_dir / "opencode-audit-aggregates.json",
               meta, agg, engine, candidates, flips, quiet, deny_hits,
               inventory, unknown, asks)
    write_queue(out_dir / "pending-rules.jsonc", meta, candidates, flips, asks)

    coverage = (round(100.0 * agg.covered_commands / agg.commands, 1)
                if agg.commands else 0)
    print("commands: {}  executed: {}  rejected: {}".format(
        agg.commands, agg.executed, agg.rejected))
    print("coverage: {}% already allowed ({} still ask, {} deny-blocked)".format(
        coverage, agg.ask_commands, agg.deny_commands))
    print("buckets:  safe {}  caution {}  unknown {}  mutating {}".format(
        agg.bucket_counts.get("safe", 0), agg.bucket_counts.get("caution", 0),
        agg.bucket_counts.get("unknown", 0), agg.bucket_counts.get("mutating", 0)))
    print("delta:    {} net-new candidates, {} flips, {} asks, {} quiet rules".format(
        len(candidates), len(flips), len(asks), len(quiet)))
    print("report:   {}".format(out_dir / "opencode-audit-report.md"))
    print("json:     {}".format(out_dir / "opencode-audit-aggregates.json"))
    print("queue:    {}".format(out_dir / "pending-rules.jsonc"))

    if args.notify:
        parts = []
        if candidates:
            parts.append("{} allow".format(len(candidates)))
        if flips:
            parts.append("{} flip".format(len(flips)))
        if asks:
            parts.append("{} ask".format(len(asks)))
        if unknown:
            parts.append("{} unknown to review".format(len(unknown)))
        notify("opencode audit", "; ".join(parts) if parts else "nothing pending")


if __name__ == "__main__":
    main()
