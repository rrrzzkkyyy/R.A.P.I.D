import csv
import os
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

import duckdb

DATA_DIR = Path(__file__).resolve().parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "rapid_vault.duckdb"

_db_lock = threading.Lock()
_con = duckdb.connect(str(DB_PATH))


def init_db() -> None:
    with _db_lock:
        _con.execute("""
            CREATE TABLE IF NOT EXISTS threat_events (
                ip VARCHAR,
                timestamp VARCHAR,
                status INTEGER,
                request VARCHAR,
                category VARCHAR
            )
        """)
        _con.execute("""
            CREATE TABLE IF NOT EXISTS ip_profiles (
                ip VARCHAR PRIMARY KEY,
                country VARCHAR,
                city VARCHAR,
                isp VARCHAR,
                asn VARCHAR,
                action_status VARCHAR DEFAULT 'MONITORED',
                blocked_reason VARCHAR DEFAULT '',
                updated_at VARCHAR
            )
        """)
        _con.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                scanned_at VARCHAR,
                engine VARCHAR,
                total_lines BIGINT,
                threat_count BIGINT,
                duration_ms DOUBLE
            )
        """)


def save_threat_events(records: list[tuple[str, str, int, str, str]]) -> None:
    """Menyimpan seluruh baris ancaman ke DuckDB secara cepat menggunakan CSV bulk load."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", delete=False, newline="", encoding="utf-8"
        ) as tmp:
            writer = csv.writer(tmp)
            writer.writerows(records)
            tmp_path = tmp.name

        safe_path = tmp_path.replace("\\", "/").replace("'", "''")
        with _db_lock:
            _con.execute("DELETE FROM threat_events")
            if records:
                _con.execute(
                    f"COPY threat_events FROM '{safe_path}' (FORMAT CSV, HEADER false)"
                )
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)


def record_scan(engine: str, total_lines: int, threat_count: int, duration_ms: float) -> None:
    now = datetime.now().isoformat(timespec="seconds")
    with _db_lock:
        _con.execute(
            "INSERT INTO scan_history VALUES (?, ?, ?, ?, ?)",
            [now, engine, total_lines, threat_count, round(duration_ms, 2)],
        )


def get_cached_profile(ip: str) -> dict[str, Any] | None:
    with _db_lock:
        row = _con.execute(
            """
            SELECT ip, country, city, isp, asn, action_status, blocked_reason, updated_at
            FROM ip_profiles
            WHERE ip = ?
            """,
            [ip],
        ).fetchone()
    if not row:
        return None
    return {
        "ip": row[0],
        "country": row[1],
        "city": row[2],
        "isp": row[3],
        "asn": row[4],
        "action_status": row[5],
        "blocked_reason": row[6],
        "updated_at": row[7],
    }


def upsert_ip_profile(
    ip: str,
    country: str,
    city: str,
    isp: str,
    asn: str,
    action_status: str = "MONITORED",
    blocked_reason: str = "",
) -> None:
    now = datetime.now().isoformat(timespec="seconds")
    with _db_lock:
        _con.execute(
            """
            INSERT OR REPLACE INTO ip_profiles
                (ip, country, city, isp, asn, action_status, blocked_reason, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [ip, country, city, isp, asn, action_status, blocked_reason, now],
        )


def get_top_threat_ips(limit: int = 10) -> list[dict[str, Any]]:
    with _db_lock:
        rows = _con.execute(
            """
            SELECT
                t.ip,
                COUNT(*) AS total_threats,
                SUM(CASE WHEN t.category = 'CANARY_TRAP' THEN 1 ELSE 0 END) AS canary_hits,
                SUM(CASE WHEN t.category = 'SQL_INJECTION' THEN 1 ELSE 0 END) AS sqli_hits,
                SUM(CASE WHEN t.category = 'PATH_TRAVERSAL' THEN 1 ELSE 0 END) AS traversal_hits,
                SUM(CASE WHEN t.category = 'AUTH_FAILURE' THEN 1 ELSE 0 END) AS auth_hits,
                COALESCE(p.country, 'Belum dilacak') AS country,
                COALESCE(p.city, '-') AS city,
                COALESCE(p.isp, '-') AS isp,
                COALESCE(p.asn, '-') AS asn,
                COALESCE(p.action_status, 'MONITORED') AS action_status,
                COALESCE(p.blocked_reason, '') AS blocked_reason
            FROM threat_events t
            LEFT JOIN ip_profiles p ON t.ip = p.ip
            GROUP BY t.ip, p.country, p.city, p.isp, p.asn, p.action_status, p.blocked_reason
            ORDER BY total_threats DESC
            LIMIT ?
            """,
            [limit],
        ).fetchall()

    results = []
    for r in rows:
        canary, sqli, traversal, auth = int(r[2]), int(r[3]), int(r[4]), int(r[5])
        # Hitung skor risiko 0-100 (Canary Trap & SQLi berbobot tertinggi)
        raw_score = min(100, canary * 5 + sqli * 3 + traversal * 3 + (auth // 50))
        risk_score = max(35, raw_score) if r[1] > 0 else 0

        if canary > 0 or risk_score >= 85:
            level = "KRITIS"
        elif risk_score >= 60:
            level = "TINGGI"
        else:
            level = "WASPADA"

        results.append(
            {
                "ip": r[0],
                "total_threats": int(r[1]),
                "breakdown": {
                    "CANARY_TRAP": canary,
                    "SQL_INJECTION": sqli,
                    "PATH_TRAVERSAL": traversal,
                    "AUTH_FAILURE": auth,
                },
                "risk_score": risk_score,
                "level": level,
                "profile": {
                    "country": r[6],
                    "city": r[7],
                    "isp": r[8],
                    "asn": r[9],
                },
                "action_status": r[10],
                "blocked_reason": r[11],
            }
        )
    return results


def get_category_summary() -> dict[str, int]:
    with _db_lock:
        rows = _con.execute(
            "SELECT category, COUNT(*) FROM threat_events GROUP BY category"
        ).fetchall()
    return {row[0]: int(row[1]) for row in rows}


def get_recent_events(limit: int = 30) -> list[dict[str, Any]]:
    with _db_lock:
        rows = _con.execute(
            """
            SELECT ip, timestamp, status, request, category
            FROM threat_events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            [limit],
        ).fetchall()
    return [
        {
            "ip": r[0],
            "timestamp": r[1],
            "status": int(r[2]),
            "request": r[3],
            "category": r[4],
        }
        for r in rows
    ]


def get_scan_history(limit: int = 10) -> list[dict[str, Any]]:
    with _db_lock:
        rows = _con.execute(
            """
            SELECT scanned_at, engine, total_lines, threat_count, duration_ms
            FROM scan_history
            ORDER BY scanned_at DESC
            LIMIT ?
            """,
            [limit],
        ).fetchall()
    return [
        {
            "scanned_at": r[0],
            "engine": r[1],
            "total_lines": int(r[2]),
            "threat_count": int(r[3]),
            "duration_ms": float(r[4]),
        }
        for r in rows
    ]


init_db()