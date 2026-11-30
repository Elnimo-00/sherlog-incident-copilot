"""Optional Slack (incoming webhook) notifications when a run pauses, resolves or escalates."""

from __future__ import annotations

import json
import logging
import urllib.request
from typing import Any

log = logging.getLogger(__name__)


def slack(url: str | None, text: str) -> bool:
    if not url:
        return False
    if not url.startswith("https://"):
        log.warning("slack webhook url must be https; not sending")
        return False
    req = urllib.request.Request(
        url,
        data=json.dumps({"text": text}).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return bool(200 <= resp.status < 300)
    except OSError as err:
        log.warning("slack notification failed: %s", err)
        return False


def run_message(state: Any, pending: dict[str, Any] | None, public_url: str) -> str:
    link = f"{public_url.rstrip('/')}/runs/{state.run_id}"
    if pending:
        acts = "; ".join(
            f"{a.get('action')}({', '.join(f'{k}={v}' for k, v in a.items() if k not in ('action', 'risk'))})"
            for a in pending.get("actions", [])
        )
        cause = state.diagnosis.root_cause if state.diagnosis else "?"
        return (
            f":warning: *{state.severity}* approval needed for `{state.run_id}`\n"
            f"*Cause:* {cause}\n*Proposed:* {acts}\n<{link}|review and approve>"
        )
    return f"{state.slack_update or state.status}\n<{link}|details>"
