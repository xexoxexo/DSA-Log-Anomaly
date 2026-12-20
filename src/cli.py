import argparse
import time
import tracemalloc

from src.engine import AnomalyEngine
from src.parser import stream_log_file, tail_log_file


def run_scan(args: argparse.Namespace) -> None:
    tracemalloc.start()
    start_time = time.perf_counter()

    response_callback = None
    if getattr(args, "response_log", None):

        def response_callback(incident, actions):
            with open(args.response_log, "a", encoding="utf-8") as response_file:
                response_file.write(
                    f"{incident.last_seen}|{incident.ip}|{incident.severity}|{','.join(actions)}|{incident.detail}\n"
                )

    engine = AnomalyEngine(
        signature_file=args.signatures,
        window_seconds=args.window,
        threshold=args.threshold,
        top_k=args.top,
        history_db=getattr(args, "history_db", None),
        correlation_window=getattr(args, "correlation_window", 300),
        correlation_threshold=getattr(args, "correlation_threshold", 2),
        response_callback=response_callback,
    )

    shown_alerts = 0
    for entry in stream_log_file(args.file):
        alerts = engine.process_entry(entry)
        for alert in alerts:
            if shown_alerts < args.max_print:
                print(f"[ALERT] {alert.timestamp_str} | IP: {alert.ip:<15} | {alert.alert_type:<15} | {alert.detail}")
                shown_alerts += 1

    if engine.total_alerts > args.max_print:
        print(f"... ({engine.total_alerts - args.max_print} alert lainnya disembunyikan)")

    elapsed = time.perf_counter() - start_time
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    throughput = int(engine.total_processed / elapsed) if elapsed > 0 else 0

    print("\n" + "=" * 52)
    print("                  SUMMARY REPORT")
    print("=" * 52)
    print(f"Total Lines Processed : {engine.total_processed:,} lines")
    print(f"Total Alerts Triggered: {engine.total_alerts:,} alerts")
    print(f"Processing Time       : {elapsed:.3f} seconds (~{throughput:,} lines/sec)")
    print(f"Peak Memory Usage     : {peak_mem / (1024 * 1024):.2f} MB")
    print("-" * 52)
    print(f"Top {args.top} Suspicious IPs:")

    top_ips = engine.top_tracker.get_top_k()
    if not top_ips:
        print("  Tidak ditemukan aktivitas mencurigakan.")
    else:
        for idx, (ip, count) in enumerate(top_ips, start=1):
            print(f"  {idx}. {ip:<16} ({count:,} alerts)")
    print("-" * 52)
    print(f"Korelasi Serangan      : {len(engine.correlated_incidents):,} insiden")
    print(
        f"Akurasi Deteksi        : {engine.metrics.accuracy:.2%} (tanpa ground truth)"
        if engine.metrics.total == 0
        else f"{engine.metrics.accuracy:.2%}"
    )
    print(f"Penyimpanan Historis   : {getattr(args, 'history_db', None) or 'Tidak aktif'}")
    print(f"Respons Otomasi        : {len(engine.automation.actions) if engine.automation else 0:,} aksi")
    print("=" * 52)
    engine.close()


def run_watch(args: argparse.Namespace) -> None:
    response_callback = None
    if getattr(args, "response_log", None):

        def response_callback(incident, actions):
            with open(args.response_log, "a", encoding="utf-8") as response_file:
                response_file.write(
                    f"{incident.last_seen}|{incident.ip}|{incident.severity}|{','.join(actions)}|{incident.detail}\n"
                )

    engine = AnomalyEngine(
        signature_file=args.signatures,
        window_seconds=args.window,
        threshold=args.threshold,
        top_k=args.top,
        history_db=getattr(args, "history_db", None),
        correlation_window=getattr(args, "correlation_window", 300),
        correlation_threshold=getattr(args, "correlation_threshold", 2),
        response_callback=response_callback,
    )
    print(f"[*] Memantau {args.file} secara real-time... (Tekan Ctrl+C untuk berhenti)\n")
    try:
        for entry in tail_log_file(args.file):
            alerts = engine.process_entry(entry)
            for alert in alerts:
                print(
                    f"[LIVE ALERT] {alert.timestamp_str} | IP: {alert.ip:<15} | {alert.alert_type:<15} | {alert.detail}"
                )
    except KeyboardInterrupt:
        print("\n[*] Pemantauan dihentikan.")
    finally:
        engine.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Real-Time Log & Anomaly Detector CLI berbasis DSA")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: scan
    scan_parser = subparsers.add_parser("scan", help="Pindai file log statis")
    scan_parser.add_argument("--file", required=True, help="Path ke file access.log")
    scan_parser.add_argument("--signatures", default="data/signatures.txt", help="Path file signatures")
    scan_parser.add_argument("--window", type=int, default=60, help="Durasi sliding window (detik)")
    scan_parser.add_argument("--threshold", type=int, default=15, help="Batas error per window")
    scan_parser.add_argument("--top", type=int, default=5, help="Jumlah Top-K IP yang ditampilkan")
    scan_parser.add_argument("--max-print", type=int, default=20, help="Maksimal alert dicetak ke layar")
    scan_parser.add_argument("--correlation-window", type=int, default=300, help="Jendela korelasi serangan (detik)")
    scan_parser.add_argument("--correlation-threshold", type=int, default=2, help="Jumlah sinyal minimum per insiden")
    scan_parser.add_argument("--history-db", help="Simpan alert dan insiden ke database SQLite")
    scan_parser.add_argument("--response-log", help="Catat respons otomasi ke file log")
    scan_parser.set_defaults(func=run_scan)

    # Subcommand: watch
    watch_parser = subparsers.add_parser("watch", help="Pantau log secara real-time")
    watch_parser.add_argument("--file", required=True, help="Path ke file access.log")
    watch_parser.add_argument("--signatures", default="data/signatures.txt", help="Path file signatures")
    watch_parser.add_argument("--window", type=int, default=60, help="Durasi sliding window (detik)")
    watch_parser.add_argument("--threshold", type=int, default=15, help="Batas error per window")
    watch_parser.add_argument("--top", type=int, default=5, help="Jumlah Top-K IP")
    watch_parser.add_argument("--correlation-window", type=int, default=300, help="Jendela korelasi serangan (detik)")
    watch_parser.add_argument("--correlation-threshold", type=int, default=2, help="Jumlah sinyal minimum per insiden")
    watch_parser.add_argument("--history-db", help="Simpan alert dan insiden ke database SQLite")
    watch_parser.add_argument("--response-log", help="Catat respons otomasi ke file log")
    watch_parser.set_defaults(func=run_watch)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
