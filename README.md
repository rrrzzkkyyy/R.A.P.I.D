# 🛡️ R.A.P.I.D. — Resilient Automated Prevention & Intrusion Defense

**Unified Active Defense & Forensic Platform** — Sistem pertahanan siber aktif (*Blue Team*) yang memadukan kecepatan pemrosesan paralel **Rust**, server labirin tipuan **Go**, otak analisis forensik **Python + DuckDB**, serta pusat kendali visual **TypeScript (React)** dalam satu arsitektur monorepo terpadu.

![Phase 1 Status](https://img.shields.io/badge/Fase_1-Selesai_(v1.0)-22c55e?style=flat-square)
![Phase 2 Status](https://img.shields.io/badge/Fase_2-Berikutnya-f59e0b?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-PyO3_%2B_Rayon-orange?style=flat-square)
![Go](https://img.shields.io/badge/Go-Labyrinth_Engine-00ADD8?style=flat-square)
![Python](https://img.shields.io/badge/Python-FastAPI_%2B_DuckDB-3776AB?style=flat-square)
![TypeScript](https://img.shields.io/badge/TypeScript-React_%2B_Vite-3178C6?style=flat-square)

---

## ✨ Ringkasan Konsep

R.A.P.I.D. dirancang bekerja pada **dua lini waktu pertahanan** dalam satu siklus umpan balik tertutup (*closed-loop intelligence*):

1. **Lini Belakang — Forensic Hunter & SOAR (Fase 1 ✅):** Membedah jutaan baris log server secara paralel menggunakan mesin Rust (`rapid_core`), menyimpan bukti ke gudang analitik lokal **DuckDB**, melacak profil GeoIP/ISP/ASN pelaku, membandingkan performa **Rust vs Python**, serta menjalankan isolasi IP aman berbasis *Whitelist* dan *Mode Dry-Run*.
2. **Lini Depan — Active Defense Anti-AI (Fase 2 & 3 🚧):** Bertindak sebagai gerbang *reverse proxy* aktif (`rapid_gateway`) dengan **3 Zona Pertahanan** (Hijau → Kuning *Adaptive Friction* WebAssembly PoW → Merah *Labirin Dunia Palsu* berbasis Go) untuk menguras waktu dan kuota token agen AI maupun bot penyerang tanpa mengganggu pengguna asli.

---

## 🏗️ Arsitektur Terpadu

```mermaid
flowchart LR
    User[Trafik Masuk<br/>Manusia / Bot / AI] --> GW[rapid_gateway<br/>Rust Proxy + Wasm PoW]

    GW -->|Zona Hijau| App[Server Asli]
    GW -->|Zona Kuning| GW
    GW -->|Zona Merah| Lab[rapid_labyrinth<br/>Go AI Tarpit & Honey-Token]

    Logs[File Log Server<br/>1 Juta+ Baris] --> Core[rapid_core<br/>Rust PyO3 + Rayon Parser]

    GW -.->|Event Real-Time| Brain[rapid_brain<br/>FastAPI + DuckDB + Local ML + Responder]
    Lab -.->|Jejak Labirin & Honey-Token| Brain
    Core -->|Klasifikasi Ancaman Paralel| Brain

    Brain -->|Update Skor & Blokir| GW
    Brain -->|REST API & WebSocket| UI[rapid_radar<br/>React + TypeScript SOC Console]
```

---

## ⚡ Highlight Performa (Hasil Uji Fase 1)

Pada pengujian lokal terhadap **1.000.000 baris log simulasi** (`server_access.log`, ~96% trafik normal dan ~4% pola serangan):

| Metrik | Hasil Terukur (`rapid_core` Rust + Rayon) |
| :--- | :--- |
| **Total Baris Log Diproses** | `1.000.000` baris |
| **Total Ancaman Terdeteksi** | `~40.000` event (`CANARY_TRAP`, `SQL_INJECTION`, `PATH_TRAVERSAL`, `AUTH_FAILURE`) |
| **Waktu Eksekusi Mesin Rust** | **~349 ms** (mode `--release`, multi-core paralel) |

---

## 📂 Struktur Monorepo

```text
RAPID/
├── .gitignore
├── README.md
├── rust-workspace/               # Cargo Workspace untuk seluruh mesin Rust
│   ├── Cargo.toml
│   ├── rapid_core/               # [✅ Fase 1] Ekstensi Python (PyO3 + Rayon + Regex)
│   ├── rapid_gateway/            # [🚧 Fase 2] Reverse Proxy 3 Zona (Tokio + Axum)
│   └── rapid_pow/                # [🚧 Fase 3] Rust -> WebAssembly Adaptive Friction PoW
├── rapid_labyrinth/              # [🚧 Fase 2] Server Labirin Palsu, AI Tarpit & Honey-Token (Go)
│   ├── go.mod
│   ├── main.go
│   └── handlers/
├── rapid_brain/                  # [✅ Fase 1 | 🚧 Fase 2-3] Otak Analisis & SOAR (Python)
│   ├── main.py                   # Server FastAPI + endpoint scan, benchmark & respons
│   ├── database.py               # Skema & bulk-load analitik DuckDB (rapid_vault.duckdb)
│   ├── responder.py              # Pelacak GeoIP/ISP/ASN, pengaman Whitelist & Dry-Run
│   ├── ml_detector.py            # [🚧 Fase 3] Deteksi anomali Behavioral DNA (Local ML)
│   ├── requirements.txt
│   └── data/                     # Database DuckDB & output blocked_ips.conf (di-gitignore)
├── rapid_radar/                  # [✅ Fase 1] Dasbor SOC Visual (React + TypeScript + Vite)
│   ├── package.json
│   └── src/
│       ├── App.tsx               # Tab Forensic Hunter (aktif) & Live Radar (pratinjau)
│       ├── App.css
│       └── types.ts
└── demo_kit/                     # Data & simulator untuk demonstrasi lokal
    ├── generate_logs.py          # [✅ Fase 1] Generator 1 juta baris log + serangan sintetis
    ├── ai_bot_simulator.py       # [🚧 Fase 2-3] Simulator bot & agen AI penyerang
    └── sample_logs/              # Output server_access.log (di-gitignore)
```

---

## 🧩 API Endpoints (`rapid_brain`)

Dokumentasi Swagger interaktif tersedia di `http://127.0.0.1:8000/docs` saat server berjalan.

| Method | Endpoint | Fungsi |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Mengecek status server, kesiapan modul `rapid_core`, dan ketersediaan file log |
| `POST` | `/api/scan` | Memindai file log menggunakan mesin `rust` atau `python`, lalu menyimpan hasil ke DuckDB |
| `POST` | `/api/benchmark` | Mengadu kecepatan eksekusi `rapid_core` (Rust) vs Python murni pada file log yang sama |
| `GET` | `/api/threats` | Mengambil ringkasan kategori ancaman, top IP pelaku (GeoIP/ISP), event terbaru, & riwayat scan |
| `POST` | `/api/respond/block` | Menjalankan isolasi IP dengan proteksi `WHITELIST_IPS` (mendukung mode `dry_run` maupun aktif) |

---

## 🚀 Cara Menjalankan (Windows / PowerShell)

### Prasyarat
Pastikan *toolchain* berikut sudah terpasang di sistem:
* **Rust & Cargo** (`rustc --version`, `cargo --version`)
* **Python 3.10+** (`python --version`)
* **Node.js LTS & npm** (`node --version`)
* **Go 1.22+** (`go version`) — untuk Fase 2

### 1. Clone Repositori
```powershell
git clone [https://github.com/](https://github.com/)<username>/<nama-repo>.git
cd <nama-repo>
```

### 2. Siapkan Virtual Environment & Kompilasi `rapid_core` (Rust → Python)
```powershell
python -m venv rapid_brain\.venv
.\rapid_brain\.venv\Scripts\Activate.ps1
pip install -r rapid_brain\requirements.txt

maturin develop --release -m rust-workspace\rapid_core\Cargo.toml
```

### 3. Generate 1 Juta Baris Log Simulasi
```powershell
python demo_kit\generate_logs.py
```

### 4. Jalankan Backend (`rapid_brain`) — Terminal 1
```powershell
.\rapid_brain\.venv\Scripts\Activate.ps1
uvicorn main:app --app-dir rapid_brain --reload --port 8000
```

### 5. Jalankan Dasbor SOC (`rapid_radar`) — Terminal 2
```powershell
cd rapid_radar
npm install
npm run dev
```

Buka browser ke **`http://localhost:5173`** untuk mengakses **R.A.P.I.D. Radar**:
* Klik **⚡ Pindai Cepat (Rust Core)** untuk memproses 1 juta baris log secara instan.
* Klik **🏁 Benchmark: Rust vs Python** untuk melihat perbandingan performa langsung beserta **Kartu Profil Pelaku** (negara, kota, ISP, ASN).
* Gunakan sakelar **Mode Dry-Run** untuk menguji simulasi pemblokiran secara aman, atau matikan untuk menulis aturan blokir ke `rapid_brain/data/blocked_ips.conf`.

---

## 🗺️ Peta Jalan Pengembangan

- [x] **Fase 1 — Fondasi Forensik & Otak Data (`v1.0-phase1`)**
  - [x] Generator 1 juta baris log simulasi (`demo_kit/generate_logs.py`)
  - [x] Mesin parser & klasifikasi paralel Rust via PyO3 + Rayon (`rapid_core`)
  - [x] Gudang forensik DuckDB, pelacak GeoIP/ISP, pengaman *Whitelist* & *Dry-Run* (`rapid_brain`)
  - [x] API FastAPI lengkap dengan *benchmark* Rust vs Python
  - [x] Dasbor SOC **Forensic Hunter** di React + TypeScript (`rapid_radar`)
- [ ] **Fase 2 — Gerbang Pertahanan Aktif & Labirin Dunia Palsu**
  - [ ] Reverse Proxy 3 Zona berbasis Tokio + Axum (`rapid_gateway`)
  - [ ] Server Labirin, *AI Tarpit*, dan penyebar *Honey-Token* berbasis Go (`rapid_labyrinth`)
  - [ ] Streaming *event real-time* (WebSocket) ke tab **Live Radar**
- [ ] **Fase 3 — Penguatan Anti-AI**
  - [ ] Modul *Adaptive Friction* WebAssembly *Proof-of-Work* bereskalasi (`rapid_pow`)
  - [ ] Penyisipan umpan tak terlihat (*Invisible Decoys*) untuk menjebak pemindai AI
  - [ ] Deteksi anomali *Behavioral DNA* dengan Local ML (`ml_detector.py`)
  - [ ] Panel metrik **"AI Attacker Resources Drained"** & simulator agen AI (`ai_bot_simulator.py`)

---

## ⚠️ Catatan Penggunaan

Proyek ini dibangun khusus untuk keperluan **pertahanan siber (*Blue Team*), pembelajaran arsitektur poliglot, dan simulasi forensik lokal**. Seluruh pengujian menggunakan data log sintetis dan mode pengaman *Dry-Run* secara bawaan.