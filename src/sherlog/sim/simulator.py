"""Platform simulator: the only place actions "happen", and the only code that reads ground truth.

Actions never touch a real system and never run shell commands. Whether the platform
recovers is decided by matching the applied actions against the scenario's fix sets;
the post-action metric stream is then the recovered or the degraded one.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SIM_MESSAGES = {
    "rollback_deploy": "rolled back {service} to {to_version}",
    "revert_config": "reverted config change {change_id}",
    "toggle_flag": "set flag {flag} = {state}",
    "restart_service": "rolling restart of {service}",
    "scale_service": "scaled {service} to {replicas} replicas",
    "rotate_cert": "issued and deployed a new client certificate for {service}",
    "expand_volume": "expanded {service} volume to {size_gb} GB",
    "dead_letter_message": "moved {message_id} from {queue} to the dead-letter queue",
    "post_status_update": "posted status update",
    "monitor_only": "no change; monitoring",
}


def _matches(matcher: dict[str, Any], action: dict[str, Any]) -> bool:
    return all(action.get(k) == v for k, v in matcher.items())


class Simulator:
    def __init__(self, scenario_dir: Path, applied: list[dict[str, Any]] | None = None) -> None:
        self.dir = scenario_dir
        truth = json.loads((scenario_dir / "ground_truth.json").read_text())
        self.fixes: list[list[dict[str, Any]]] = truth["fixes"]
        self.applied: list[dict[str, Any]] = list(applied or [])

    def apply(self, action: dict[str, Any]) -> str:
        self.applied.append(dict(action))
        template = SIM_MESSAGES.get(str(action.get("action")), "applied {action}")
        try:
            msg = template.format(**action)
        except KeyError:
            msg = f"applied {action.get('action')}"
        return f"[simulated] {msg}"

    def recovered(self) -> bool:
        return any(
            all(any(_matches(m, a) for a in self.applied) for m in fix) for fix in self.fixes
        )

    def post_metrics(self) -> dict[str, Any]:
        name = "recovered_metrics.json" if self.recovered() else "degraded_metrics.json"
        data: dict[str, Any] = json.loads((self.dir / name).read_text())
        return data
