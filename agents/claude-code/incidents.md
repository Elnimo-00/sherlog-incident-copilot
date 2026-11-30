---
description: List sherlog incidents waiting for a human decision
allowed-tools: Bash(sherlog pending:*), Bash(sherlog show:*)
---
Run `sherlog pending --json`. For each run show: run_id, severity, alert, service and the
proposed actions with their risk. If there are none, say so in one line.
For more detail on one, run `sherlog show <run_id> --json`.
