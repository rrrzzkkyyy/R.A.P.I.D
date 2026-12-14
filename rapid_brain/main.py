import re
import time
from pathlib import Path
from typing import Literal

import rapid_core
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import database
import responder

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOG_PATH = PROJECT_ROOT / "demo_kit" / "sample_logs" / "server_access.log"

# Regex identik dengan rapid_core (Rust) untuk benchmark yang adil
LOG_RE = re.compile(r'^(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})')
CANARY_RE = re.compile(r"(/\.env|/backup\.sql|/admin-debug|/phpmyadmin)", re.IGNORECASE)
SQLI_RE = re.compile(r"(union\s+select|or\s+1=1|drop\s+table|--|')", re.IGNORECASE)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)")

app = FastAPI(
    title="R.A.P.I.D. Brain API",
    description="Resilient Automated Prevention & Intrusion Defense — Forensic & SOAR Engine",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    engine: Literal["rust", "python"] = "rust"
    file_path: str | None = None


class BlockRequest(BaseModel):
    ip: str
    reason: str = "Terdeteksi aktivitas intrusi berulang"
    dry_run: bool = True


def scan_logs_python(path: str, threats_only: bool = True):
    """Pemindai Python murni sebagai pembanding kecepatan (baseline) terhadap Rust."""
    total_parsed = 0
    counts: dict[str, int] = {}
    records: list[tuple[str, str, int, str, str]] = []

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            m = LOG_RE.match(line)
            if not m:
                continue
            ip, ts, request, status_str = m.groups()
            status = int(status_str)

            if CANARY_RE.search(request):
                kategori = "CANARY_TRAP"
            elif SQLI_RE.search(request):
                kategori = "SQL_INJECTION"
            elif TRAVERSAL_RE.search(request):
                kategori = "PATH_TRAVERSAL"
            elif status in (401, 403):
                kategori = "AUTH_FAILURE"
            else:
                kategori = "NORMAL"

            total_parsed += 1
            counts[kategori] = counts.get(kategori, 0) + 1

            if not threats_only or kategori != "NORMAL":
                records.append((ip, ts, status, request, kategori))

    return total_parsed, counts, records


def resolve_log_path(custom_path: str | None) -> Path:
    target = Path(custom_path) if custom_path else DEFAULT_LOG_PATH
    if not target.is_absolute():
        target = PROJECT_ROOT / target
    if not target.exists():
        raise HTTPException(
            status_code=404,
            detail=f"File log tidak ditemukan: {target}. Jalankan demo_kit/generate_logs.py terlebih dahulu.",
        )
    return target


def enrich_top_ips() -> None:
    """Melacak GeoIP/ISP untuk IP ancaman teratas yang belum tersimpan di cache DuckDB."""
    top_ips = database.get_top_threat_ips(limit=10)
    for item in top_ips:
        ip = item["ip"]
        cached = database.get_cached_profile(ip)
        if cached and cached["country"] not in ("Belum dilacak", "Offline / Timeout"):
            continue
        profile = responder.lookup_ip_profile(ip)
        database.upsert_ip_profile(
            ip=ip,
            country=profile["country"],
            city=profile["city"],
            isp=profile["isp"],
            asn=profile["asn"],
            action_status=cached["action_status"] if cached else "MONITORED",
            blocked_reason=cached["blocked_reason"] if cached else "",
        )


@app.get("/api/health")
def health_check():
    return {
        "status": "online",
        "service": "R.A.P.I.D. Brain (Phase 1)",
        "rust_core_loaded": hasattr(rapid_core, "scan_and_classify_logs"),
        "default_log_exists": DEFAULT_LOG_PATH.exists(),
    }


@app.post("/api/scan")
def run_scan(req: ScanRequest):
    log_path = resolve_log_path(req.file_path)

    t0 = time.perf_counter()
    if req.engine == "rust":
        total, counts, threats = rapid_core.scan_and_classify_logs(str(log_path), True)
    else:
        total, counts, threats = scan_logs_python(str(log_path), True)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)

    database.save_threat_events(threats)
    database.record_scan(req.engine, total, len(threats), duration_ms)
    enrich_top_ips()

    return {
        "engine": req.engine,
        "file": log_path.name,
        "total_lines": total,
        "threat_count": len(threats),
        "duration_ms": duration_ms,
        "category_counts": counts,
        "top_threats": database.get_top_threat_ips(limit=10),
        "recent_events": database.get_recent_events(limit=25),
    }


@app.post("/api/benchmark")
def run_benchmark(file_path: str | None = None):
    """Membandingkan kecepatan Rust (rapid_core) vs Python murni pada file log yang sama."""
    log_path = resolve_log_path(file_path)

    t0 = time.perf_counter()
    rust_total, rust_counts, rust_threats = rapid_core.scan_and_classify_logs(str(log_path), True)
    rust_ms = round((time.perf_counter() - t0) * 1000, 2)

    t1 = time.perf_counter()
    py_total, _, py_threats = scan_logs_python(str(log_path), True)
    python_ms = round((time.perf_counter() - t1) * 1000, 2)

    speedup = round(python_ms / rust_ms, 2) if rust_ms > 0 else 0.0

    database.save_threat_events(rust_threats)
    database.record_scan("rust", rust_total, len(rust_threats), rust_ms)
    database.record_scan("python", py_total, len(py_threats), python_ms)
    enrich_top_ips()

    return {
        "file": log_path.name,
        "total_lines": rust_total,
        "threat_count": len(rust_threats),
        "rust_ms": rust_ms,
        "python_ms": python_ms,
        "speedup_factor": speedup,
        "category_counts": rust_counts,
        "top_threats": database.get_top_threat_ips(limit=10),
        "recent_events": database.get_recent_events(limit=25),
    }


@app.get("/api/threats")
def get_threats():
    return {
        "category_summary": database.get_category_summary(),
        "top_threats": database.get_top_threat_ips(limit=10),
        "recent_events": database.get_recent_events(limit=30),
        "scan_history": database.get_scan_history(limit=10),
    }


@app.post("/api/respond/block")
def block_ip(req: BlockRequest):
    cached = database.get_cached_profile(req.ip)
    profile = (
        {
            "country": cached["country"],
            "city": cached["city"],
            "isp": cached["isp"],
            "asn": cached["asn"],
        }
        if cached
        else responder.lookup_ip_profile(req.ip)
    )

    result = responder.contain_ip(
        ip=req.ip,
        reason=req.reason,
        profile=profile,
        dry_run=req.dry_run,
    )

    if result["status"] in ("BLOCKED", "DRY_RUN_BLOCKED"):
        database.upsert_ip_profile(
            ip=req.ip,
            country=profile["country"],
            city=profile["city"],
            isp=profile["isp"],
            asn=profile["asn"],
            action_status=result["status"],
            blocked_reason=req.reason,
        )

    return result