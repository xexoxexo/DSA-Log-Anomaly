import sys
from pathlib import Path

from src.cli import main as cli_main
from src.engine import AnomalyEngine
from src.parser import parse_line, stream_log_file


def test_parse_line_valid_and_invalid():
    valid_line = (
        '192.168.1.10 - - [19/Dec/2026:10:00:01 +0700] "GET /.env HTTP/1.1" 404 512'
    )
    entry = parse_line(valid_line)
    assert entry is not None
    assert entry.ip == "192.168.1.10"
    assert entry.path == "/.env"
    assert entry.status == 404

    # Baris log rusak harus mengembalikan None tanpa crash
    assert parse_line("CORRUPTED_LOG_LINE_DATA") is None


def test_anomaly_engine_integration(tmp_path: Path):
    # Buat file signature & log sementara menggunakan fixture tmp_path bawaan pytest
    sig_file = tmp_path / "signatures.txt"
    sig_file.write_text("/.env|Exposed Config\n", encoding="utf-8")

    log_file = tmp_path / "access.log"
    log_file.write_text(
        '10.0.0.99 - - [19/Dec/2026:10:00:01 +0700] "GET /.env HTTP/1.1" 404 120\n'
        '10.0.0.99 - - [19/Dec/2026:10:00:02 +0700] "GET /login HTTP/1.1" 401 120\n',
        encoding="utf-8",
    )

    engine = AnomalyEngine(signature_file=str(sig_file), window_seconds=60, threshold=2, top_k=3)

    for entry in stream_log_file(str(log_file)):
        engine.process_entry(entry)

    assert engine.total_processed == 2
    # 1 alert SIGNATURE_MATCH (/.env) + 1 alert RATE_ANOMALY (2 error dalam 60s)
    assert engine.total_alerts == 2
    assert engine.top_tracker.get_top_k() == [("10.0.0.99", 2)]


def test_cli_scan_execution(tmp_path: Path, monkeypatch, capsys):
    sig_file = tmp_path / "signatures.txt"
    sig_file.write_text("/wp-admin|CMS Scan\n", encoding="utf-8")

    log_file = tmp_path / "access.log"
    log_file.write_text(
        '45.33.32.156 - - [19/Dec/2026:10:00:05 +0700] "GET /wp-admin HTTP/1.1" 403 300\n',
        encoding="utf-8",
    )

    # Simulasi argumen command line
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "log-detector",
            "scan",
            "--file",
            str(log_file),
            "--signatures",
            str(sig_file),
        ],
    )

    cli_main()
    captured = capsys.readouterr()

    assert "SUMMARY REPORT" in captured.out
    assert "45.33.32.156" in captured.out
    assert "CMS Scan" in captured.out
