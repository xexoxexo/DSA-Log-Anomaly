from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from src.engine import Alert


@dataclass(slots=True)
class CorrelatedAttack:
    incident_id: str
    first_seen: str
    last_seen: str
    ip: str
    alert_types: list[str]
    severity: str
    confidence: float
    detail: str


class AttackCorrelator:
    """Menggabungkan beberapa sinyal dari IP yang sama dalam jendela waktu."""

    def __init__(self, window_seconds: int = 300, minimum_alerts: int = 2) -> None:
        self.window_seconds = window_seconds
        self.minimum_alerts = minimum_alerts
        self._events: dict[str, deque[tuple[float, Alert]]] = defaultdict(deque)
        self.incidents: list[CorrelatedAttack] = []

    def correlate(self, timestamp: float, alerts: Iterable[Alert]) -> list[CorrelatedAttack]:
        alert_list = list(alerts)
        if not alert_list:
            return []

        ip = alert_list[0].ip
        window = self._events[ip]
        cutoff = timestamp - self.window_seconds
        while window and window[0][0] < cutoff:
            window.popleft()

        window.extend((timestamp, alert) for alert in alert_list)
        types = list(dict.fromkeys(alert.alert_type for _, alert in window))

        if len(window) < self.minimum_alerts:
            return []

        incident_id = f"{ip}-{len(self.incidents) + 1}"
        confidence = min(1.0, 0.55 + (len(types) * 0.15) + ((len(window) - 2) * 0.05))
        severity = "HIGH" if len(types) >= 2 or confidence >= 0.8 else "MEDIUM"
        first_seen = window[0][1].timestamp_str
        last_seen = window[-1][1].timestamp_str
        incident = CorrelatedAttack(
            incident_id=incident_id,
            first_seen=first_seen,
            last_seen=last_seen,
            ip=ip,
            alert_types=types,
            severity=severity,
            confidence=round(confidence, 2),
            detail=f"{len(window)} sinyal terkorelasi: {', '.join(types)}",
        )
        self.incidents.append(incident)
        return [incident]
