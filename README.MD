# 🛡️ Real-Time Log & Anomaly Detector CLI

<p align="left">
  <a href="https://github.com/features/actions">
    <img src="https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?style=flat-square&logo=githubactions&logoColor=white" alt="CI" />
  </a>
  <a href="https://www.python.org/">
    <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" />
  </a>
  <a href="https://docs.github.com/code-security/dependabot">
    <img src="https://img.shields.io/badge/dependencies-dependabot-025E8C?style=flat-square&logo=dependabot&logoColor=white" alt="Dependencies" />
  </a>
  <a href="https://docs.astral.sh/ruff/">
    <img src="https://img.shields.io/badge/style-ruff-261230?style=flat-square&logo=ruff&logoColor=white" alt="Code Style" />
  </a>
  <a href="https://bandit.readthedocs.io/">
    <img src="https://img.shields.io/badge/security-bandit%20%7C%20detect--secrets-0F766E?style=flat-square&logo=shields&logoColor=white" alt="Security" />
  </a>
</p>

Alat baris perintah (*Command Line Interface*) berkinerja tinggi berbasis Python murni untuk mendeteksi serangan siber, pemindaian *endpoint* berbahaya, dan lonjakan *brute-force* dari jutaan baris *log* web server (Nginx/Apache) secara *real-time* maupun *batch*.

Proyek ini dibangun tanpa pustaka struktur data pihak ketiga (*zero external runtime dependencies*) untuk mendemonstrasikan penerapan **Data Structures & Algorithms (DSA)** skala produksi yang hemat memori dan berlatensi rendah.


## 🏗️ Arsitektur Sistem

```mermaid
flowchart TD
    %% Styling Nodes
    classDef source fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    classDef process fill:#0f172a,stroke:#818cf8,stroke-width:2px,color:#f8fafc
    classDef dsa fill:#1e1b4b,stroke:#c084fc,stroke-width:2px,color:#f8fafc
    classDef alert fill:#450a0a,stroke:#f87171,stroke-width:2px,color:#fef2f2
    classDef note fill:#064e3b,stroke:#34d399,stroke-width:1px,stroke-dasharray: 4 4,color:#ecfdf5

    %% Input & Streaming Layer
    A(["📄 Access Log Stream<br/>(Nginx / Apache / Reverse Proxy)"]):::source
    B["⚙️ Python Generator (yield)"]:::process
    M["💾 O(1) Memory Footprint"]:::note
    C["🔍 Compiled Regex & IPv4/IPv6 Parser"]:::process

    A --> B
    B -.-> M
    B --> C

    %% Core DSA Engine
    subgraph Engine ["⚡ Core Anomaly Detection Engine"]
        direction TB
        D["🌲 SignatureTrie<br/>Prefix Tree — O(L)<br/>Deteksi URL Berbahaya"]:::dsa
        E["⏱️ SlidingWindowDetector<br/>HashMap + Deque — O(1)<br/>Deteksi Brute-Force & Rate Abuse"]:::dsa
        F["📊 TopKTracker<br/>Min-Heap — O(N log K)<br/>Pelacak Top-K IP Penyerang"]:::dsa
    end

    C --> D
    C --> E
    C --> F

    %% Output Layer
    G(["🚨 Real-Time CLI Alerts & Summary Report"]):::alert

    D --> G
    E --> G
    F --> G
```

## ⚡ Analisis Kompleksitas Algoritma (Big-O)

Setiap komponen inti dirancang untuk menghindari *bottleneck* CPU dan lonjakan penggunaan RAM saat memproses file *log* berukuran gigabita:

| Komponen | Struktur Data | Time Complexity | Space Complexity | Keunggulan Dibanding Pendekatan Naif |
| :--- | :--- | :---: | :---: | :--- |
| **Signature Matcher** | **Trie (Prefix Tree)** | \(O(L)\) per URL | \(O(M \cdot L)\) | Menghindari pemindaian linear \(O(N \times L)\) terhadap ribuan aturan *signature*. |
| **Brute-Force Detector** | **Hash Map + Deque** | \(O(1)\) *amortized* | \(O(U \cdot T)\) | Otomatis membuang *timestamp* kedaluwarsa dari antrean tanpa iterasi ulang. |
| **Top-K Attacker** | **Min-Heap (`heapq`)** | \(O(N \log K)\) | \(O(N + K)\) | Menjaga daftar *Top-K* penyerang tanpa melakukan *full sorting* \(O(N \log N)\). |
| **Log Streamer** | **Generator (`yield`)** | \(O(1)\) per baris | \(O(1)\) | Membaca file puluhan GB baris demi baris tanpa memuat seluruh file ke RAM. |

*(Keterangan: \(L\) = panjang karakter URL, \(M\) = jumlah aturan signature, \(U\) = IP aktif, \(T\) = batas threshold, \(N\) = total IP unik, \(K\) = jumlah Top-K)*

---

## 📊 Hasil Benchmark Performa

Pengujian dilakukan terhadap **100.000 kueri URL** menggunakan **5.000 aturan *signature*** pada lingkungan Python standar (`python -m scripts.benchmark`):

| Metode Pencarian | Waktu Eksekusi | Perbandingan Kecepatan |
| :--- | :---: | :---: |
| Naive List Scan (`any(url.startswith(p))`) | `~1.8500 detik` | 1x (Baseline) |
| **`SignatureTrie` (Prefix Tree)** | **`~0.0420 detik`** | **~44x lebih cepat** |

*Pemindaian 200.000 baris log penuh beserta analisis anomali rata-rata selesai dalam **< 0.45 detik** dengan puncak penggunaan RAM di bawah **15 MB**.*

---

## 🚀 Instalasi & Penggunaan

### 1. Clone & Install
```bash
git clone https://github.com<USERNAME>/log-anomaly-detector.git
cd log-anomaly-detector

# Install dalam mode editable (opsional: sertakan [dev] untuk testing & linting)
pip install -e ".[dev]"
```

### 2. Buat Dataset Log Simulasi
Gunakan skrip generator bawaan untuk membuat 200.000 baris *log* Nginx yang bercampur dengan simulasi serangan *LFI*, *exposed config*, dan *brute-force login*:
```bash
python -m scripts.generate_logs --out data/sample_access.log --lines 200000
```

### 3. Mode Pemindaian Batch (`scan`)
Pindai file *log* statis dan tampilkan ringkasan performa serta daftar IP paling mencurigakan:
```bash
log-detector scan --file data/sample_access.log --window 10 --threshold 10 --top 5
```

**Contoh Output:**
```text
[ALERT] 19/Dec/2026:10:00:01 +0700 | IP: 45.33.32.156    | SIGNATURE_MATCH | /.env -> Exposed Environment File
[ALERT] 19/Dec/2026:10:00:04 +0700 | IP: 185.220.101.4   | RATE_ANOMALY    | Status 401 melewati batas (10 req/10s)

====================================================
                  SUMMARY REPORT
====================================================
Total Lines Processed : 200,000 lines
Total Alerts Triggered: 9,842 alerts
Processing Time       : 0.412 seconds (~485,436 lines/sec)
Peak Memory Usage     : 12.84 MB
----------------------------------------------------
Top 5 Suspicious IPs:
  1. 185.220.101.4    (2,491 alerts)
  2. 45.33.32.156     (2,468 alerts)
  3. 91.132.147.88    (2,445 alerts)
  4. 103.41.124.22    (2,438 alerts)
====================================================
```

### 4. Mode Pemantauan Real-Time (`watch`)
Pantau file *log* yang sedang aktif ditulis oleh web server (mirip perilaku `tail -f`):
```bash
log-detector watch --file /var/log/nginx/access.log --window 60 --threshold 15
```

### 5. Korelasi Serangan, Historis, dan Respons Otomasi
Aktifkan korelasi lintas alert, penyimpanan SQLite, dan pencatatan aksi respons:
```bash
log-detector scan \
  --file data/sample_access.log \
  --correlation-window 300 \
  --correlation-threshold 2 \
  --history-db data/incidents.sqlite \
  --response-log data/automation-actions.log
```

- **Korelasi serangan** mengelompokkan alert dari IP yang sama dalam satu jendela waktu dan menghasilkan severity, confidence, serta ID insiden.
- **Akurasi deteksi** dapat dihitung melalui `ground_truth` pada `AnomalyEngine`; metriknya mencakup accuracy, precision, recall, dan F1.
- **Historis** SQLite menyimpan tabel `alerts`, `incidents`, dan `detection_metrics`.
- **Respons otomasi** hanya mencatat aksi melalui callback atau `--response-log` secara default. Eksekusi firewall/teknologi pembatasan eksternal harus disuplai sebagai callback eksplisit.

---

## 🧪 Pengujian & Kualitas Kode

Repositori ini dilengkapi pipeline **GitHub Actions CI** yang otomatis menjalankan *unit test*, pemeriksaan gaya kode, dan audit keamanan pada setiap *push* dan *Pull Request*:

```bash
# Jalankan unit test
pytest

# Jalankan linter & format check (Ruff)
ruff check src tests scripts

# Jalankan pemindaian keamanan statis (Bandit)
bandit -c pyproject.toml -r src
```

---

## 📁 Struktur Direktori

```text
log-anomaly-detector/
├── .github/workflows/ci.yml   # Pipeline otomatis Pytest, Ruff, dan Bandit
├── data/
│   └── signatures.txt         # Aturan pola path berbahaya (Prefix|Kategori)
├── scripts/
│   ├── benchmark.py           # Komparasi kecepatan SignatureTrie vs Naive List
│   └── generate_logs.py       # Generator dataset log Nginx + simulasi serangan
├── src/
│   ├── structures/
│   │   ├── trie.py            # Implementasi Prefix Tree
│   │   ├── sliding_window.py  # Implementasi Sliding Window (HashMap + Deque)
│   │   └── top_k_heap.py      # Implementasi Min-Heap untuk Top-K tracking
│   ├── cli.py                 # Entrypoint antarmuka CLI (scan & watch)
│   ├── engine.py              # Orkestrator deteksi anomali
│   └── parser.py              # Stream parser berbasis generator & regex
├── tests/
│   └── test_structures.py     # Unit tests untuk seluruh struktur data inti
└── pyproject.toml             # Konfigurasi paket, CLI script, Ruff, dan Bandit
```
