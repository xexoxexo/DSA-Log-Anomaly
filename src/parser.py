import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Iterator, Optional, TextIO

# Format standar Nginx / Apache Combined Log
LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^\s]+)\s+[^"]+"\s+(?P<status>\d{3})\s+(?P<size>\d+)'
)

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(slots=True)
class LogEntry:
    ip: str
    timestamp: float
    raw_time: str
    method: str
    path: str
    status: int


def parse_line(line: str) -> Optional[LogEntry]:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    raw_time = match.group("timestamp")
    try:
        dt = datetime.strptime(raw_time, TIMESTAMP_FORMAT)
        ts = dt.timestamp()
    except ValueError:
        ts = time.time()

    return LogEntry(
        ip=match.group("ip"),
        timestamp=ts,
        raw_time=raw_time,
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
    )


def stream_log_file(filepath: str) -> Iterator[LogEntry]:
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            entry = parse_line(line)
            if entry:
                yield entry


def tail_log_file(filepath: str, poll_interval: float = 0.2) -> Iterator[LogEntry]:
    """Memantau baris baru secara real-time (mirip tail -f)."""
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)  # Lompat ke akhir file
        while True:
            line = f.readline()
            if not line:
                time.sleep(poll_interval)
                continue
            entry = parse_line(line)
            if entry:
                yield entry
