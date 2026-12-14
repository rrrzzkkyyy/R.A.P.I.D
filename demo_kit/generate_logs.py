import os
import random
from datetime import datetime, timedelta

OUTPUT_PATH = os.path.join("demo_kit", "sample_logs", "server_access.log")
TOTAL_LINES = 1_000_000

# IP normal (trafik internal/pengguna biasa)
NORMAL_IPS = [f"10.0.{i}.{j}" for i in range(1, 5) for j in range(10, 60)]

# IP publik simulasi (DNS publik terkenal agar aman dipakai uji GeoIP/ISP nanti)
SIMULATED_THREAT_IPS = [
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "208.67.222.222",
    "185.220.101.1",
]

NORMAL_REQUESTS = [
    ("GET /", 200),
    ("GET /dashboard", 200),
    ("GET /api/v1/products", 200),
    ("GET /api/v1/profile", 200),
    ("POST /api/v1/orders", 201),
    ("GET /static/app.js", 304),
    ("GET /assets/logo.png", 200),
    ("GET /unknown-page", 404),
]

CANARY_REQUESTS = [
    ("GET /.env", 404),
    ("GET /backup.sql", 403),
    ("GET /admin-debug", 403),
    ("GET /phpmyadmin", 404),
]

SQLI_REQUESTS = [
    ("GET /api/v1/search?q=test' OR 1=1--", 400),
    ("GET /api/v1/items?id=1 UNION SELECT 1,2,3", 400),
    ("POST /api/v1/filter?sort=name;DROP TABLE users--", 400),
]

TRAVERSAL_REQUESTS = [
    ("GET /download?file=../../etc/passwd", 403),
    ("GET /assets/..\\..\\win.ini", 403),
]

AUTH_FAIL_REQUESTS = [
    ("POST /login", 401),
    ("POST /api/v1/auth/token", 401),
    ("GET /admin/panel", 403),
]


def main() -> None:
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    start_time = datetime(2026, 12, 14, 7, 0, 0)

    print(f"Membuat {TOTAL_LINES:,} baris log simulasi ke {OUTPUT_PATH}...")
    buffer = []
    chunk_size = 50_000

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        for i in range(TOTAL_LINES):
            ts = (start_time + timedelta(milliseconds=i * 15)).strftime("%Y-%m-%dT%H:%M:%S")
            roll = random.random()

            if roll < 0.96:
                ip = random.choice(NORMAL_IPS)
                req, status = random.choice(NORMAL_REQUESTS)
            elif roll < 0.985:
                ip = random.choice(SIMULATED_THREAT_IPS)
                req, status = random.choice(AUTH_FAIL_REQUESTS)
            elif roll < 0.992:
                ip = random.choice(SIMULATED_THREAT_IPS[:3])
                req, status = random.choice(SQLI_REQUESTS)
            elif roll < 0.996:
                ip = random.choice(SIMULATED_THREAT_IPS[1:4])
                req, status = random.choice(TRAVERSAL_REQUESTS)
            else:
                ip = random.choice(SIMULATED_THREAT_IPS[:2])
                req, status = random.choice(CANARY_REQUESTS)

            buffer.append(f'{ip} [{ts}] "{req}" {status}\n')

            if len(buffer) >= chunk_size:
                f.writelines(buffer)
                buffer.clear()

        if buffer:
            f.writelines(buffer)

    size_mb = os.path.getsize(OUTPUT_PATH) / (1024 * 1024)
    print(f"Selesai! Ukuran file: {size_mb:.2f} MB")


if __name__ == "__main__":
    main()