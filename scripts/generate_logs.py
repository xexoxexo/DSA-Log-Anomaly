import argparse
import random
from datetime import datetime, timedelta, timezone

NORMAL_PATHS = ["/", "/home", "/products", "/about", "/api/v1/items", "/assets/app.js", "/login"]
ATTACK_PATHS = [
    "/.env",
    "/.git/config",
    "/wp-admin/install.php",
    "/etc/passwd",
    "/phpmyadmin/index.php",
]
NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 150)]
ATTACKER_IPS = ["45.33.32.156", "185.220.101.4", "103.41.124.22", "91.132.147.88"]


def generate(output_path: str, total_lines: int) -> None:
    base_time = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone(timedelta(hours=7)))
    with open(output_path, "w", encoding="utf-8") as f:
        for i in range(total_lines):
            current_time = base_time + timedelta(milliseconds=i * 15)
            ts_str = current_time.strftime("%d/%b/%Y:%H:%M:%S %z")

            # 5% trafik adalah simulasi serangan
            if random.random() < 0.05:
                ip = random.choice(ATTACKER_IPS)
                if random.random() < 0.5:
                    path = random.choice(ATTACK_PATHS)
                    status = 404
                else:
                    path = "/login"
                    status = 401
            else:
                ip = random.choice(NORMAL_IPS)
                path = random.choice(NORMAL_PATHS)
                status = 200

            size = random.randint(250, 4500)
            f.write(f'{ip} - - [{ts_str}] "GET {path} HTTP/1.1" {status} {size}\n')


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="data/sample_access.log")
    parser.add_argument("--lines", type=int, default=200000)
    args = parser.parse_args()
    generate(args.out, args.lines)
    print(f"Berhasil membuat {args.lines:,} baris log di {args.out}")
