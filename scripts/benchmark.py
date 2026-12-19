import random
import string
import time

from src.structures.trie import SignatureTrie


def run_benchmark(num_patterns: int = 5000, num_queries: int = 100000) -> None:
    trie = SignatureTrie()
    naive_list = []

    # Buat 5.000 pola signature acak
    for i in range(num_patterns):
        rand_prefix = "/" + "".join(random.choices(string.ascii_lowercase, k=12)) + f"_{i}"
        trie.insert(rand_prefix, "Malicious")
        naive_list.append(rand_prefix)

    # Buat 100.000 URL uji
    queries = [
        "/" + "".join(random.choices(string.ascii_lowercase, k=15))
        for _ in range(num_queries)
    ]

    # 1. Uji Pendekatan Naif (List Linear Scan)
    start_naive = time.perf_counter()
    for q in queries:
        _ = any(q.startswith(p) for p in naive_list)
    naive_time = time.perf_counter() - start_naive

    # 2. Uji Pendekatan Trie (Prefix Tree)
    start_trie = time.perf_counter()
    for q in queries:
        _ = trie.match_prefix(q)
    trie_time = time.perf_counter() - start_trie

    speedup = naive_time / trie_time if trie_time > 0 else 0
    print(f"Jumlah Aturan Signature : {num_patterns:,}")
    print(f"Jumlah Pencarian URL    : {num_queries:,}")
    print("-" * 42)
    print(f"Naive List Search       : {naive_time:.4f} detik")
    print(f"SignatureTrie Search    : {trie_time:.4f} detik")
    print(f"Percepatan (Speedup)    : {speedup:.1f}x lebih cepat")


if __name__ == "__main__":
    run_benchmark()
