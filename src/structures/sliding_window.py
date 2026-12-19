from collections import deque
from typing import Deque, Dict


class SlidingWindowDetector:
    """
    Mendeteksi lonjakan request mencurigakan per IP dalam jendela waktu tertentu.
    Time Complexity: O(1) amortized per event.
    Space Complexity: O(U * T), U = jumlah IP aktif, T = threshold.
    """

    def __init__(self, window_seconds: int = 60, threshold: int = 15) -> None:
        self.window_seconds = window_seconds
        self.threshold = threshold
        self.ip_windows: Dict[str, Deque[float]] = {}

    def record_event(self, ip: str, timestamp: float) -> bool:
        if ip not in self.ip_windows:
            self.ip_windows[ip] = deque()

        window = self.ip_windows[ip]
        cutoff = timestamp - self.window_seconds

        # Buang timestamp yang sudah keluar dari jendela waktu
        while window and window[0] < cutoff:
            window.popleft()

        window.append(timestamp)
        return len(window) >= self.threshold
