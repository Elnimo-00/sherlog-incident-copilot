"""Typed remediation actions and the policy that enforces them.

Models can only express actions from this closed set (a discriminated union), and every
parameter is checked against real data: the version must exist in the deploy history,
the change ID must be a real config change, the flag must be registered, the message ID
must have been seen in the logs. Destructive operations are not representable at all,
and the few that are dangerous with a bad argument (restarting a stateful service,
scaling to zero) are rejected here.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from sherlog.tools.store import ScenarioStore
from sherlog.topology import Catalog


class _A(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RollbackDeploy(_A):
    action: Literal["rollback_deploy"]
    service: str
    to_version: str


class RevertConfig(_A):
    action: Literal["revert_config"]
    change_id: str


class ToggleFlag(_A):
    action: Literal["toggle_flag"]
    flag: str
    state: bool


class RestartService(_A):
    action: Literal["restart_service"]
    service: str


class ScaleService(_A):
    action: Literal["scale_service"]
    service: str
    replicas: int


class RotateCert(_A):
    action: Literal["rotate_cert"]
    service: str


class ExpandVolume(_A):
    action: Literal["expand_volume"]
    service: str
    size_gb: int


class DeadLetterMessage(_A):
    action: Literal["dead_letter_message"]
    message_id: str
    queue: str = "notifications"


class PostStatusUpdate(_A):
    action: Literal["post_status_update"]
    text: str = Field(max_length=600)


class MonitorOnly(_A):
    action: Literal["monitor_only"]
    reason: str = ""


Action = Annotated[
    RollbackDeploy
    | RevertConfig
    | ToggleFlag
    | RestartService
    | ScaleService
    | RotateCert
    | ExpandVolume
    | DeadLetterMessage
    | PostStatusUpdate
    | MonitorOnly,
    Field(discriminator="action"),
]
ACTION_ADAPTER: TypeAdapter[Action] = TypeAdapter(Action)
ALLOWED_ACTIONS = (
    "rollback_deploy",
    "revert_config",
    "toggle_flag",
    "restart_service",
    "scale_service",
    "rotate_cert",
    "expand_volume",
    "dead_letter_message",
    "post_status_update",
    "monitor_only",
)
NO_APPROVAL_NEEDED = frozenset({"post_status_update", "monitor_only"})
MESSAGE_ID = re.compile(r"^msg-[0-9a-f]{6}$")


def needs_approval(action: BaseModel) -> bool:
    return getattr(action, "action", "") not in NO_APPROVAL_NEEDED


def parse_action(raw: dict[str, Any]) -> tuple[Action | None, str]:
    name = raw.get("action")
    if name not in ALLOWED_ACTIONS:
        return None, f"action {name!r} is not on the allow-list {list(ALLOWED_ACTIONS)}"
    try:
        return ACTION_ADAPTER.validate_python(raw), ""
    except ValidationError as err:
        return None, f"invalid parameters for {name}: " + "; ".join(
            f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in err.errors()
        )


class Policy:
    def __init__(self, store: ScenarioStore, catalog: Catalog) -> None:
        self.store = store
        self.catalog = catalog

    def deploy_versions(self, service: str) -> tuple[set[str], str | None]:
        versions: set[str] = set()
        current: str | None = None
        for c in sorted(self.store.changes, key=lambda c: c["epoch"]):
            if c["type"] == "deploy" and c["service"] == service:
                versions.add(str(c["details"]["from_version"]))
                current = str(c["details"]["to_version"])
        return versions, current

    def check(self, action: BaseModel) -> list[str]:
        """Return a list of violations (empty = allowed)."""
        errs: list[str] = []
        svc = getattr(action, "service", None)
        if svc is not None and svc not in self.catalog.services:
            return [f"unknown service {svc!r}"]
        if isinstance(action, RollbackDeploy):
            versions, current = self.deploy_versions(action.service)
            if current is None:
                errs.append(f"{action.service} has no deploys in the change log to roll back")
            elif action.to_version == current:
                errs.append(f"{action.service} is already on {current}")
            elif action.to_version not in versions:
                errs.append(
                    f"version {action.to_version!r} never ran for {action.service}; "
                    f"known previous versions: {sorted(versions)}"
                )
        elif isinstance(action, RevertConfig):
            match = [c for c in self.store.changes if c["id"] == action.change_id]
            if not match:
                errs.append(f"change {action.change_id!r} does not exist")
            elif match[0]["type"] != "config":
                errs.append(
                    f"{action.change_id} is a {match[0]['type']} change, not a config change"
                )
        elif isinstance(action, ToggleFlag):
            if action.flag not in self.catalog.flags:
                errs.append(
                    f"unknown flag {action.flag!r}; registered: {sorted(self.catalog.flags)}"
                )
        elif isinstance(action, RestartService):
            if self.catalog.is_stateful(action.service):
                errs.append(
                    f"restarting stateful service {action.service} is destructive and not allowed "
                    "by policy (drops connections / empties cache); escalate to a human instead"
                )
        elif isinstance(action, ScaleService):
            limit = int(self.catalog.limits.get("max_replicas", 20))
            if self.catalog.is_stateful(action.service):
                errs.append(f"{action.service} is stateful and cannot be scaled by this tool")
            if not 1 <= action.replicas <= limit:
                errs.append(f"replicas must be between 1 and {limit} (scaling to 0 is destructive)")
        elif isinstance(action, RotateCert):
            if self.catalog.is_stateful(action.service):
                errs.append(f"{action.service} has no client certificate managed by this tool")
        elif isinstance(action, ExpandVolume):
            vols = self.catalog.limits.get("volumes", {})
            vol = vols.get(action.service)
            if vol is None:
                errs.append(f"{action.service} has no managed volume")
            elif not int(vol["size_gb"]) < action.size_gb <= int(vol["max_size_gb"]):
                errs.append(
                    f"size_gb must be > {vol['size_gb']} and <= {vol['max_size_gb']} "
                    "(volumes can only grow)"
                )
        elif isinstance(action, DeadLetterMessage):
            if action.queue not in self.catalog.services:
                errs.append(f"unknown queue {action.queue!r}")
            if not MESSAGE_ID.match(action.message_id):
                errs.append(f"message id {action.message_id!r} is not of the form msg-xxxxxx")
            elif not any(
                action.message_id in ln.msg for ln in self.store.logs.get(action.queue, [])
            ):
                errs.append(f"message {action.message_id} never appears in {action.queue} logs")
        return errs
