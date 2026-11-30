---
description: Approve the fix sherlog proposed for a paused incident (human decision)
argument-hint: <run_id> [note]
allowed-tools: Bash(sherlog show:*), Bash(sherlog resume:*)
---
The user typed this command, so the approval comes from them. Only act on the run ID they gave.

1. Run `sherlog show <run_id> --json` (the first word of: $ARGUMENTS). If `status` is not
   `paused`, stop and say why.
2. Show the user the exact `awaiting_approval` actions you are about to approve.
3. Run `sherlog resume <run_id> --approve --note "<rest of the arguments>" --by claude-code-user --json`.
4. Report `actions_taken`, whether `verified_recovery` is true, and the `postmortem_path`.
   If the status is `escalated`, report `escalation_reason`.
