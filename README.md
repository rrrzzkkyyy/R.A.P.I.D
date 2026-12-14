# 🛡️ R.A.P.I.D.
### Resilient Automated Prevention & Intrusion Defense
**Unified Active Defense & Forensic Platform — Anti-AI Blue Team Edition**

![Rust](https://img.shields.io/badge/Rust-Workspace-orange?logo=rust)
![Go](https://img.shields.io/badge/Go-Labyrinth-00ADD8?logo=go)
![Python](https://img.shields.io/badge/Python-FastAPI%20%2B%20DuckDB-3776AB?logo=python)
![TypeScript](https://img.shields.io/badge/TypeScript-React%20%2B%20Vite-3178C6?logo=typescript)
![Status](https://img.shields.io/badge/Status-In%20Development%20(Fase%201)-blue)

---

## 📖 Tentang Proyek

**R.A.P.I.D.** adalah sistem pertahanan siber aktif (*Blue Team*) yang menggabungkan dua lini pertahanan dalam satu siklus intelijen tertutup (*closed-loop intelligence*):

1. **Lini Belakang — Forensik & SOAR Lokal (v1):** Membedah jutaan baris log server secara paralel menggunakan Rust (`PyO3` + `Rayon`), mengorelasinya di DuckDB, melacak profil GeoIP/ISP pelaku, dan melakukan pemblokiran darurat otomatis dengan pengaman *whitelist*.
2. **Lini Depan — Pertahanan Aktif Anti-AI (v2):** Berdiri sebagai *reverse proxy* aktif dengan **3 Zona Pertahanan**, **Adaptive Friction** berbasis WebAssembly (*Proof-of-Work* bereskalasi), serta **Labirin Dunia Palsu (*AI Tarpit*)** berbasis Go untuk menjebak dan menguras sumber daya penyerang manusia maupun agen AI otomatis.

### 🚦 Konsep 3 Zona Pertahanan
- **🟢 Zona Hijau (Skor 0–30):** Trafik normal langsung diteruskan ke server asli tanpa hambatan.
- **🟡 Zona Kuning (Skor 31–70 — *Adaptive Friction*):** Menyisipkan teka-teki *Proof-of-Work* (WebAssembly) tak terlihat yang ringan bagi *browser* manusia (~20 ms), tetapi melumpuhkan skrip bot & agen AI otomatis.
- **🔴 Zona Merah (Skor >70 / Menyentuh *Canary* — *Labirin Dunia Palsu*):** Mengalihkan penyerang secara diam-diam ke server tiruan Go (*AI Tarpit*) berisi respons lambat dan data palsu ber-**Honey-Token** untuk melacak pelaku lintas IP/VPN.

---

## 🏗️ Arsitektur Sistem

```mermaid
flowchart LR
    User[Trafik Masuk<br/>Manusia / Bot / AI] --> GW[rapid_gateway<br/>Rust Proxy + Wasm PoW]

    GW -->|Zona Hijau| App[Server Asli]
    GW -->|Zona Kuning| GW
    GW -->|Zona Merah| Lab[rapid_labyrinth<br/>Go AI Tarpit & Honey-Token]

    Logs[File Log Historis<br/>Server / Firewall] --> Core[rapid_core<br/>Rust PyO3 + Rayon Parser]

    GW -.->|Event Real-Time| Brain[rapid_brain<br/>Python + DuckDB + Local ML + Responder]
    Lab -.->|Jejak Labirin & Honey-Token| Brain
    Core -->|Hasil Parsing Jutaan Log| Brain

    Brain -->|Update Skor Risiko & Blacklist| GW
    Brain -->|API & WebSocket| UI[rapid_radar<br/>TypeScript / React Dashboard]
```

---

## 🧰 Technology Stack

| Pilar | Bahasa & Teknologi | Peran Utama |
| :--- | :--- | :--- |
| **Rust Workspace** | Rust (`PyO3`, `Rayon`, `Tokio`, `Axum`, `wasm-bindgen`) | Mesin parser jutaan log paralel (`rapid_core`), *reverse proxy* 3 zona (`rapid_gateway`), dan modul *Adaptive Friction* WebAssembly (`rapid_pow`). |
| **Labyrinth Engine** | Go (Golang) | Server dunia palsu (*AI Tarpit*), penyedia *endpoint* & data tiruan ber-*Honey-Token*, serta penguras waktu/token agen AI penyerang. |
| **Intelligence & SOAR** | Python (`FastAPI`, `DuckDB`, `scikit-learn`) | Otak analisis terpusat, database forensik lokal, deteksi *Behavioral DNA* (Local ML), pelacak GeoIP/ISP, dan pemblokiran otomatis. |
| **Unified Dashboard** | TypeScript (`React`, `Vite`, `Oxlint`) | Pusat kendali visual 2 mode: **Live Radar** (peta zona & labirin) dan **Forensic Hunter** (audit log raksasa & *benchmark* Rust vs Python). |

---

## 📂 Struktur Direktori (Monorepo)

```text
RAPID/
├── rust-workspace/               # Cargo Workspace untuk seluruh modul Rust
│   ├── Cargo.toml
│   ├── rapid_core/               # [Fase 1] Ekstensi Python (PyO3 + Rayon) parser jutaan log
│   ├── rapid_gateway/            # [Fase 2] Reverse Proxy (Tokio + Axum), 3 Zona & Umpan AI
│   └── rapid_pow/                # [Fase 3] Rust -> WebAssembly (Adaptive Friction PoW)
├── rapid_labyrinth/              # [Fase 2] Server Labirin Palsu, AI Tarpit & Honey-Token (Go)
├── rapid_brain/                  # [Fase 1-3] FastAPI, DuckDB Vault, Local ML & GeoIP Responder
├── rapid_radar/                  # [Fase 1-3] Dasbor Visual React + TypeScript (2 Mode)
├── demo_kit/                     # Generator 1 juta log & simulator bot/AI untuk demo lokal
├── docs/                         # Dokumentasi arsitektur & cetak biru proyek
├── .gitignore
└── README.md
```

---

## 🗺️ Peta Jalan Pengembangan (Roadmap)

- [x] **Inisialisasi:** Setup monorepo, Cargo Workspace, modul Go, Python `.venv`, dan React + TypeScript (Vite).
- [ ] **Fase 1 — Fondasi Forensik & Otak Data:**
  - [ ] Generator 1 juta baris log simulasi (`demo_kit/generate_logs.py`).
  - [ ] Mesin parser paralel Rust (`rapid_core`) dengan PyO3 + Rayon.
  - [ ] API FastAPI, DuckDB Vault, & Pelacak GeoIP/ISP (`rapid_brain`).
  - [ ] Tab *Forensic Hunter* & *benchmark* Rust vs Python di `rapid_radar`.
- [ ] **Fase 2 — Gerbang Aktif & Labirin Dunia Palsu:**
  - [ ] Reverse Proxy 3 Zona (`rapid_gateway`).
  - [ ] Server AI Tarpit & penyebar *Honey-Token* (`rapid_labyrinth`).
  - [ ] Integrasi *event real-time* ke DuckDB.
- [ ] **Fase 3 — Penguatan Anti-AI:**
  - [ ] Modul WebAssembly *Adaptive Friction* bereskalasi (`rapid_pow`).
  - [ ] *Invisible Decoys* & deteksi anomali *Behavioral DNA* (Local ML).
  - [ ] Tab *Live Radar* & metrik **AI Attacker Resources Drained**.

---

## ⚡ Prasyarat & Instalasi Cepat

Pastikan *toolchain* berikut sudah terpasang di sistem:
- **Rust & Cargo** (`rustc --version`)
- **Go** (`go version`)
- **Python 3.11+** (`python --version`)
- **Node.js LTS & npm** (`node --version`)

### 1. Clone Repositori
```powershell
git clone https://github.com/<username>/<nama-repo>.git
cd <nama-repo>
```

### 2. Siapkan Lingkungan Python (`rapid_brain`)
```powershell
cd rapid_brain
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install maturin fastapi uvicorn duckdb
cd ..
```

### 3. Verifikasi Workspace Rust
```powershell
cd rust-workspace
cargo check
cd ..
```

### 4. Siapkan Dasbor (`rapid_radar`)
```powershell
cd rapid_radar
npm install
npm run dev
```

---

## ⚠️ Catatan Keamanan

Proyek ini dikembangkan murni untuk tujuan **pertahanan siber (*Blue Team*)**, riset keamanan defensif, dan simulasi di lingkungan lokal/terisolasi. Seluruh skrip simulasi pada `demo_kit/` hanya ditujukan untuk pengujian terhadap server lokal milik sendiri.