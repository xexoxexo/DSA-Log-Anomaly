from dataclasses import dataclass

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


class AnomalyEngine:
    def __init__(
        self,
        signature_file: str,
        window_seconds: int = 60,
        threshold: int = 15,
        top_k: int = 5,
    ) -> None:
        self.trie = SignatureTrie()
        self.window_detector = SlidingWindowDetector(window_seconds, threshold)
        self.top_tracker = TopKTracker(top_k)
        self.total_processed = 0
        self.total_alerts = 0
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
                    )
                )

        if alerts:
            self.total_alerts += len(alerts)
            self.top_tracker.record(entry.ip)

        return alerts
