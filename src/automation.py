from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from src.correlation import CorrelatedAttack


@dataclass(slots=True)
class ResponseAction:
    incident_id: str
    ip: str
    action: str
    severity: str
    detail: str


class ResponseAutomation:
    """Menjalankan respons melalui callback; tidak menjalankan firewall tanpa persetujuan eksplisit."""

    def __init__(
        self,
        callback: Callable[[CorrelatedAttack, list[str]], Any] | None = None,
        block_threshold: str = "HIGH",
    ) -> None:
        self.callback = callback
        self.block_threshold = block_threshold
        self.actions: list[ResponseAction] = []

    def respond(self, incident: CorrelatedAttack) -> ResponseAction:
        actions = ["LOG_INCIDENT"]
        if incident.severity == "HIGH" or self.block_threshold == "MEDIUM":
            actions.append("QUARANTINE_REVIEW")

        action = ResponseAction(
            incident_id=incident.incident_id,
            ip=incident.ip,
            action=",".join(actions),
            severity=incident.severity,
            detail=incident.detail,
        )
        self.actions.append(action)
        if self.callback is not None:
            self.callback(incident, actions)
        return action

    def execute(self, incident: CorrelatedAttack) -> ResponseAction:
        return self.respond(incident)
