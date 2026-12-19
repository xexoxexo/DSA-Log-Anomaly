from typing import Dict, Optional


class TrieNode:
    def __init__(self) -> None:
        self.children: Dict[str, "TrieNode"] = {}
        self.category: Optional[str] = None


class SignatureTrie:
    """
    Prefix Tree (Trie) untuk deteksi pola URL/path berbahaya secara instan.
    Time Complexity:
      - insert: O(L), L = panjang pola
      - match_prefix: O(L), L = panjang URL
    Space Complexity: O(M * L), M = jumlah pola unik
    """

    def __init__(self) -> None:
        self.root = TrieNode()

    def insert(self, pattern: str, category: str) -> None:
        node = self.root
        for char in pattern:
            if char not in node.children:
                node.children[char] = TrieNode()
            node = node.children[char]
        node.category = category

    def match_prefix(self, url_path: str) -> Optional[str]:
        node = self.root
        for char in url_path:
            if char not in node.children:
                return None
            node = node.children[char]
            if node.category is not None:
                return node.category
        return None
