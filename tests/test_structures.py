from src.structures.sliding_window import SlidingWindowDetector
from src.structures.top_k_heap import TopKTracker
from src.structures.trie import SignatureTrie


def test_signature_trie():
    trie = SignatureTrie()
    trie.insert("/.env", "Exposed Config")
    trie.insert("/wp-admin", "CMS Scan")

    assert trie.match_prefix("/.env.production") == "Exposed Config"
    assert trie.match_prefix("/wp-admin/users.php") == "CMS Scan"
    assert trie.match_prefix("/home/dashboard") is None


def test_sliding_window_detector():
    detector = SlidingWindowDetector(window_seconds=10, threshold=3)
    ip = "10.0.0.5"

    assert detector.record_event(ip, 100.0) is False
    assert detector.record_event(ip, 102.0) is False
    # Kejadian ke-3 dalam 10 detik memicu alert
    assert detector.record_event(ip, 105.0) is True
    # Loncat ke detik 120 -> kejadian lama (100, 102, 105) terhapus
    assert detector.record_event(ip, 120.0) is False


def test_top_k_tracker():
    tracker = TopKTracker(k=2)
    for _ in range(5):
        tracker.record("1.1.1.1")
    for _ in range(2):
        tracker.record("2.2.2.2")
    for _ in range(8):
        tracker.record("3.3.3.3")

    assert tracker.get_top_k() == [("3.3.3.3", 8), ("1.1.1.1", 5)]
