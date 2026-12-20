from collections.abc import Callable
from dataclasses import dataclass

from src.correlation import CorrelatedAttack
from src.parser import LogEntry
from src.structures.sliding_window import SlidingWindowDetector
from src.structures.top_k_heap import TopKTracker
from src.structures.trie import SignatureTrie

SUSPICIOUS_STATUS_CODES = {401, 403, 404, 429, 500}


@dataclass(slots=True)
class Alert:
    timestamp_str: str
    ip: str
    alert_type: str
    detail: str
    severity: str = "MEDIUM"
    confidence: float = 0.8
    correlation_id: str | None = None


@dataclass(slots=True)
class DetectionMetrics:
    true_positive: int = 0
    false_positive: int = 0
    true_negative: int = 0
    false_negative: int = 0

    @property
    def total(self) -> int:
        return self.true_positive + self.false_positive + self.true_negative + self.false_negative

    @property
    def accuracy(self) -> float:
        return (self.true_positive + self.true_negative) / self.total if self.total else 0.0

    @property
    def precision(self) -> float:
        denominator = self.true_positive + self.false_positive
        return self.true_positive / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        denominator = self.true_positive + self.false_negative
        return self.true_positive / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        return (
            2 * self.precision * self.recall / (self.precision + self.recall) if (self.precision + self.recall) else 0.0
        )

    def update(self, predicted_attack: bool, actual_attack: bool) -> None:
        if predicted_attack and actual_attack:
            self.true_positive += 1
        elif predicted_attack:
            self.false_positive += 1
        elif actual_attack:
            self.false_negative += 1
        else:
            self.true_negative += 1

    @property
    def accuracy_score(self) -> float:
        return self.accuracy

    @property
    def precision_score(self) -> float:
        return self.precision

    @property
    def recall_score(self) -> float:
        return self.recall

    @property
    def f1_score(self) -> float:
        return self.f1

    def as_dict(self) -> dict[str, int | float]:
        return {
            "true_positive": self.true_positive,
            "false_positive": self.false_positive,
            "true_negative": self.true_negative,
            "false_negative": self.false_negative,
            "accuracy": round(self.accuracy, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


class AnomalyEngine:
    def __init__(
        self,
        signature_file: str,
        window_seconds: int = 60,
        threshold: int = 15,
        top_k: int = 5,
        ground_truth: Callable[[LogEntry], bool] | None = None,
        history_db: str | None = None,
        correlation_window: int = 300,
        correlation_threshold: int = 2,
        response_callback: Callable[[object, list[str]], object] | None = None,
    ) -> None:
        self.trie = SignatureTrie()
        self.window_detector = SlidingWindowDetector(window_seconds, threshold)
        self.top_tracker = TopKTracker(top_k)
        self.total_processed = 0
        self.total_alerts = 0
        self.metrics = DetectionMetrics()
        self.ground_truth = ground_truth
        self.history = None
        self.correlator = None
        self.automation = None
        if history_db:
            from src.history import AlertHistory

            self.history = AlertHistory(history_db)
        if correlation_window > 0:
            from src.automation import ResponseAutomation
            from src.correlation import AttackCorrelator

            self.correlator = AttackCorrelator(correlation_window, correlation_threshold)
            self.automation = ResponseAutomation(callback=response_callback)
        self._load_signatures(signature_file)

    def _load_signatures(self, filepath: str) -> None:
        with open(filepath, encoding="utf-8") as f:
            for line in f:
                clean = line.strip()
                if not clean or clean.startswith("#"):
                    continue
                if "|" in clean:
                    pattern, category = clean.split("|", 1)
                    self.trie.insert(pattern.strip(), category.strip())

    def process_entry(self, entry: LogEntry) -> list[Alert]:
        self.total_processed += 1
        alerts: list[Alert] = []

        # 1. Cek kecocokan URL berbahaya dengan Trie O(L)
        matched_category: str | None = self.trie.match_prefix(entry.path)
        if matched_category:
            alerts.append(
                Alert(
                    timestamp_str=entry.raw_time,
                    ip=entry.ip,
                    alert_type="SIGNATURE_MATCH",
                    detail=f"{entry.path} -> {matched_category}",
                    severity="HIGH",
                    confidence=0.95,
                )
            )

        # 2. Cek lonjakan status error / brute-force dengan Sliding Window O(1)
        if entry.status in SUSPICIOUS_STATUS_CODES:
            is_anomaly = self.window_detector.record_event(entry.ip, entry.timestamp)
            if is_anomaly:
                alerts.append(
                    Alert(
                        timestamp_str=entry.raw_time,
                        ip=entry.ip,
                        alert_type="RATE_ANOMALY",
                        detail=(
                            f"Status {entry.status} melewati batas "
                            f"({self.window_detector.threshold} req/"
                            f"{self.window_detector.window_seconds}s)"
                        ),
                        severity="MEDIUM",
                        confidence=0.85,
                    )
                )

        if alerts:
            self.total_alerts += len(alerts)
            self.top_tracker.record(entry.ip)
            if self.correlator is not None:
                incidents = self.correlator.correlate(entry.timestamp, alerts)
                for incident in incidents:
                    for alert in alerts:
                        alert.correlation_id = incident.incident_id
                    if self.history is not None:
                        self.history.record_incident(incident)
                    if self.automation is not None:
                        self.automation.respond(incident)

            if self.history is not None:
                self.history.record_alerts(alerts)

        if self.ground_truth is not None:
            actual_attack = self.ground_truth(entry)
            self.metrics.update(bool(alerts), actual_attack)

        return alerts

    @property
    def detection_metrics(self) -> DetectionMetrics:
        return self.metrics

    @property
    def accuracy(self) -> float:
        return self.metrics.accuracy

    def record_outcome(self, predicted_attack: bool, actual_attack: bool) -> None:
        self.metrics.update(predicted_attack, actual_attack)

    @property
    def correlated_incidents(self) -> list[CorrelatedAttack]:
        return self.correlator.incidents if self.correlator is not None else []

    def close(self) -> None:
        if self.history is not None:
            self.history.close()
