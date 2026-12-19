import heapq
from typing import Dict, List, Tuple


class TopKTracker:
    """
    Melacak Top-K entitas dengan frekuensi tertinggi menggunakan Min-Heap.
    Time Complexity:
      - record: O(1)
      - get_top_k: O(N log K), N = total IP unik, K = jumlah top item
    Space Complexity: O(N) untuk tabel frekuensi, O(K) untuk heap.
    """

    def __init__(self, k: int = 5) -> None:
        self.k = k
        self.counts: Dict[str, int] = {}

    def record(self, key: str) -> None:
        self.counts[key] = self.counts.get(key, 0) + 1

    def get_top_k(self) -> List[Tuple[str, int]]:
        if self.k <= 0:
            return []

        min_heap: List[Tuple[int, str]] = []
        for key, count in self.counts.items():
            if len(min_heap) < self.k:
                heapq.heappush(min_heap, (count, key))
            elif count > min_heap[0][0]:
                heapq.heapreplace(min_heap, (count, key))

        # Urutkan dari terbesar ke terkecil untuk tampilan laporan
        result = [(key, count) for count, key in sorted(min_heap, reverse=True)]
        return result
