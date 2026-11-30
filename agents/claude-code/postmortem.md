---
description: Show the blameless postmortem sherlog wrote for an incident
argument-hint: <run_id>
allowed-tools: Bash(sherlog show:*)
---
Run `sherlog show $ARGUMENTS --postmortem` and present the postmortem as-is (it is
markdown). Afterwards, offer to turn its action items into tickets or a PR description.
