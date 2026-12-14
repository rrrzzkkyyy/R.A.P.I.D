import ipaddress
import json
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

# IP penting yang tidak boleh pernah diblokir otomatis
WHITELIST_IPS = {"127.0.0.1", "::1", "192.168.1.1", "10.0.0.1"}

DATA_DIR = Path(__file__).resolve().parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
BLOCKLIST_FILE = DATA_DIR / "blocked_ips.conf"


def is_protected_ip(ip: str) -> tuple[bool, str]:
    if ip in WHITELIST_IPS:
        return True, "Terdaftar pada WHITELIST_IPS"
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return True, "Alamat IP jaringan internal / loopback"
    except ValueError:
        return True, "Format IP tidak valid"
    return False, ""


def lookup_ip_profile(ip: str) -> dict[str, str]:
    """Mengambil informasi negara, kota, ISP, dan ASN dari IP publik."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return {
                "country": "Jaringan Internal",
                "city": "Lokal",
                "isp": "Private LAN",
                "asn": "INTERNAL",
            }
    except ValueError:
        return {"country": "Tidak valid", "city": "-", "isp": "-", "asn": "-"}

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,as"
        req = urllib.request.Request(url, headers={"User-Agent": "RAPID-Defense/1.0"})
        with urllib.request.urlopen(req, timeout=3) as res:
            data = json.loads(res.read().decode("utf-8"))
            if data.get("status") == "success":
                return {
                    "country": data.get("country") or "Tidak diketahui",
                    "city": data.get("city") or "-",
                    "isp": data.get("isp") or "-",
                    "asn": data.get("as") or "-",
                }
    except Exception:
        pass

    return {"country": "Offline / Timeout", "city": "-", "isp": "-", "asn": "-"}


def contain_ip(
    ip: str,
    reason: str,
    profile: dict[str, str] | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Menjalankan isolasi IP (simulasi Dry-Run atau tulis ke blocked_ips.conf)."""
    protected, note = is_protected_ip(ip)
    if protected:
        return {
            "status": "WHITELISTED",
            "ip": ip,
            "message": f"Pemblokiran dibatalkan: {note}",
            "dry_run": dry_run,
        }

    resolved_profile = profile or lookup_ip_profile(ip)
    ts = datetime.now().isoformat(timespec="seconds")

    if dry_run:
        return {
            "status": "DRY_RUN_BLOCKED",
            "ip": ip,
            "reason": reason,
            "profile": resolved_profile,
            "message": f"[SIMULASI] IP {ip} ditandai untuk blokir tanpa mengubah konfigurasi jaringan.",
            "dry_run": True,
        }

    # Mode aktif: catat aturan blokir ke daftar lokal (format siap pakai untuk Nginx)
    with open(BLOCKLIST_FILE, "a", encoding="utf-8") as f:
        f.write(
            f"deny {ip}; # [{ts}] Alasan: {reason} | "
            f"Negara: {resolved_profile['country']} | ISP: {resolved_profile['isp']}\n"
        )

    return {
        "status": "BLOCKED",
        "ip": ip,
        "reason": reason,
        "profile": resolved_profile,
        "message": f"IP {ip} resmi ditambahkan ke {BLOCKLIST_FILE.name}.",
        "dry_run": False,
    }