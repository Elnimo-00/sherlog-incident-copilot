---
description: Reject the fix sherlog proposed; the incident escalates to a human
argument-hint: <run_id> <reason>
allowed-tools: Bash(sherlog resume:*)
---
Run `sherlog resume <run_id> --reject --note "<reason>" --by claude-code-user --json`, where
run_id is the first word of `$ARGUMENTS` and the reason is the rest. Report the
`escalation_reason` and the hand-off: what was ruled out and what is still unknown.
