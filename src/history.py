from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from src.correlation import CorrelatedAttack

if TYPE_CHECKING:
    from src.engine import Alert


class AlertHistory:
    def __init__(self, database_path: str) -> None:
        Path(database_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self.database_path = str(Path(database_path).expanduser())
        self._connection = sqlite3.connect(self.database_path)
        self._connection.row_factory = sqlite3.Row
        self._create_schema()

    def _create_schema(self) -> None:
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                detail TEXT NOT NULL,
                correlation_id TEXT
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                ip TEXT NOT NULL,
                alert_types TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                detail TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS detection_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                true_positive INTEGER NOT NULL,
                false_positive INTEGER NOT NULL,
                true_negative INTEGER NOT NULL,
                false_negative INTEGER NOT NULL,
                accuracy REAL NOT NULL,
                precision REAL NOT NULL,
                recall REAL NOT NULL,
                f1 REAL NOT NULL
            );
            """
        )

    def record_alerts(self, alerts: Iterable[Alert]) -> None:
        rows = [
            (
                alert.timestamp_str,
                alert.ip,
                alert.alert_type,
                alert.severity,
                alert.confidence,
                alert.detail,
                alert.correlation_id,
            )
            for alert in alerts
        ]
        self._connection.executemany(
            "INSERT INTO alerts "
            "(timestamp, ip, alert_type, severity, confidence, detail, correlation_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )

    def record_incident(self, incident: CorrelatedAttack) -> None:
        self._connection.execute(
            "INSERT OR REPLACE INTO incidents "
            "(incident_id, first_seen, last_seen, ip, alert_types, severity, confidence, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                incident.incident_id,
                incident.first_seen,
                incident.last_seen,
                incident.ip,
                ",".join(incident.alert_types),
                incident.severity,
                incident.confidence,
                incident.detail,
            ),
        )

    def record_metrics(self, timestamp: str, metrics: object) -> None:
        self._connection.execute(
            "INSERT INTO detection_metrics "
            "(timestamp, true_positive, false_positive, true_negative, false_negative, "
            "accuracy, precision, recall, f1) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                timestamp,
                getattr(metrics, "true_positive", 0),
                getattr(metrics, "false_positive", 0),
                getattr(metrics, "true_negative", 0),
                getattr(metrics, "false_negative", 0),
                getattr(metrics, "accuracy", 0.0),
                getattr(metrics, "precision", 0.0),
                getattr(metrics, "recall", 0.0),
                getattr(metrics, "f1", 0.0),
            ),
        )

    def close(self) -> None:
        self._connection.commit()
        self._connection.close()
