---
name: opencode-audit
description: Audit OpenCode session history and recommend shell permission rule changes from real usage evidence, as a delta against the rules already in effect. Use when the user wants fewer permission prompts, wants to review or tune their allow/ask/deny rules based on actual usage, asks why they are approving so many commands, or wants the weekly audit automation set up or refreshed.
---

# OpenCode Audit

Run the bundled script against the local OpenCode database, read only its aggregates, and turn them into rule recommendations the user applies through their own config workflow. Works on any OpenCode V2 install: no paths, keys, or repo specifics are assumed.

Open with this status block, marking each gate as you go:

```
• Scope (window, project filter, output location)
• Run (script invocation, timeout, database safety)
• Delta (rules in effect are never re-proposed)
• Review (unknown bucket only, seed refinement)
• Apply (evidence presentation, user-applied config)
• Automate (weekly cron, overlap, timeout)
```

## Gates

1. Scope: confirm the window (default 7 days, --all for full history, --since/--until for a range), any --project filter, and the output location (default ~/.opencode-audit, the same home the weekly automation writes to; --out overrides). Skip questions the user already answered.
2. Run: invoke the script with python3 and an explicit multi-minute shell timeout:

   ```
   python3 scripts/opencode-audit.py --days 8
   ```

   The database (~2 GB) is copied via the SQLite backup API before anything is read; that copy takes 1-3 minutes, so a default 2-minute tool timeout kills the run. Set at least 300000 ms. The script is stdlib-only, never writes the original database, and deletes its temp copy when done. If the copy or a query fails, report the error and stop — never fall back to reading the raw database or the session tables directly.
3. Delta: the report is computed against the user's live rule set — global config, project chain, and saved always-approvals — with OpenCode's matching semantics. Treat every suggestion as delta-only: a rule already in effect must never be re-proposed just because older sessions also used the command. Never bulk-read session transcripts to double-check the script; the report's aggregates are the sole input.
4. Review (on-demand LLM step, never part of the weekly automation): the script deliberately does not guess — its unknown bucket is this step's worklist, sized for a single pass. When invoked, classify each entry as safe, caution, or mutating from its samples, and craft narrowed allow variants for the queue's flip entries from the report samples — a flip allow must be narrower than the ask it follows. When the same misclassification recurs across runs, edit the seed tables in scripts/opencode-audit.py so it sticks. Classification fails toward ask: when unsure, leave it unknown or move it to caution — never to safe.
5. Apply: the pending queue (~/.opencode-audit/pending-rules.jsonc in the setup below) carries every script-derived recommendation with evidence — allows and asks are paste-ready, flips are flagged for the review pass to narrow. Present them with their evidence, plus quiet rules worth pruning. Rejection history outranks frequency: a label with rejections is never proposed for allow, no matter how frequent. The user applies changes through their own config workflow — never edit their permission config autonomously. When the user finishes acting on a report — rules applied, or candidates consciously rejected — record the moment: write the current timestamp (ISO format) to the last-applied marker the automation reads (~/.opencode-audit/last-applied in the setup below), so the next audit window starts there. Redact anything sensitive before a report or snippet is committed anywhere.
6. Automate: offer the weekly automation (OpenCode 2.4+): a shell action running the script with an absolute --out into a stable output home outside any repo (suggested ~/.opencode-audit, overwritten each run), a --since-file pointing at a last-applied marker in the same place, a cron trigger in the user's timezone, and --notify so each run posts a native macOS notification with the pending counts — the loop's tap on the shoulder, confirmed even when nothing is pending. Each run then audits the unacted delta: from the marker's timestamp, or — when no readable marker exists — from the beginning of session history. Do not seed the marker at setup; it first appears when the user acts on a report, and until then full history is correct. Shell actions run without a model and without the interactive two-minute default — the copy-then-query workload completes in them. Create it from a session in the repo, via /automation in the TUI, the automation Code Mode tool, or the automations API, then verify the first run's outcome and output. A prompt action to a dedicated session is the alternative for automating the review pass on the same cadence; then the Run gate's timeout requirement applies to that agent's own shell call, and a session-scoped allow rule covers the unattended script invocation. Failed runs are recorded without disabling the automation — check the recorded outcome and output rather than assuming success.
