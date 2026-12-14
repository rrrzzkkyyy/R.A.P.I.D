# PROJECT DOCUMENTATION: R.A.P.I.D.
## *Resilient Automated Prevention & Intrusion Defense*

> **Status Dokumen:** Cetak Biru Arsitektur Terpadu (*Unified Active Defense & Forensic Platform*) & Analisis Kode Prototipe
>
> **Arsitektur:** Gabungan Lini Depan *Real-Time* (*Active Defense Anti-AI*) + Lini Belakang Forensik (*High-Speed Mini-SIEM & SOAR*)
>
> **Catatan Ruang Lingkup:** Dokumen ini membedakan secara tegas antara **Fakta Implementasi (Kode Prototipe Fase 1)** yang telah tersedia pada catatan proyek dan **Rancangan Arsitektur Target (Fase 2 & Fase 3)** yang menjadi panduan pembangunan penuh.

---

## Daftar Isi

1. [BAB 1 — PROJECT OVERVIEW](#bab-1--project-overview)
2. [BAB 2 — PROJECT CONCEPT & FUNDAMENTALS](#bab-2--project-concept--fundamentals)
3. [BAB 3 — TECHNOLOGY STACK](#bab-3--technology-stack)
4. [BAB 4 — SYSTEM ARCHITECTURE](#bab-4--system-architecture)
5. [BAB 5 — PROJECT DIRECTORY STRUCTURE](#bab-5--project-directory-structure)
6. [BAB 6 — FEATURE DOCUMENTATION](#bab-6--feature-documentation)
7. [BAB 7 — CODE EXPLANATION](#bab-7--code-explanation)
8. [BAB 8 — DATABASE DOCUMENTATION](#bab-8--database-documentation)
9. [BAB 9 — SYSTEM WORKFLOW](#bab-9--system-workflow)
10. [BAB 10 — INSTALLATION & CONFIGURATION](#bab-10--installation--configuration)
11. [BAB 11 — SECURITY & CODE QUALITY](#bab-11--security--code-quality)
12. [BAB 12 — TESTING & VALIDATION](#bab-12--testing--validation)
13. [BAB 13 — PROJECT LIMITATIONS](#bab-13--project-limitations)
14. [BAB 14 — FUTURE DEVELOPMENT & ROADMAP](#bab-14--future-development--roadmap)
15. [BAB 15 — CONCLUSION](#bab-15--conclusion)

---

## BAB 1 — PROJECT OVERVIEW

### 1.1 Nama Proyek
**R.A.P.I.D.** — *Resilient Automated Prevention & Intrusion Defense*  
*Tagline:* **Unified High-Speed Threat Detection, Forensic Hunting & Anti-AI Active Defense Platform**

### 1.2 Deskripsi Proyek
**R.A.P.I.D.** adalah platform pertahanan siber aktif (*Blue Team*) terpadu yang menggabungkan dua lini pertahanan dalam satu siklus intelijen tertutup (*closed-loop intelligence*):

1. **Lini Depan — *Real-Time Active Defense* (Inline Proxy):** Mencegat trafik masuk secara langsung menggunakan gerbang **Rust** dengan **3 Zona Pertahanan**, *Adaptive Friction* berbasis **WebAssembly (Wasm)**, serta **Labirin Dunia Palsu (*AI Tarpit*)** berbasis **Go** untuk menjebak penyerang manusia maupun agen AI otomatis.
2. **Lini Belakang — *Forensic & SOAR Engine* (Batch & Audit):** Membedah jutaan baris file log historis secara paralel menggunakan **Rust (PyO3 + Rayon)**, mengorelasikan ancaman di **DuckDB + Python**, melacak profil jaringan (GeoIP/ISP/ASN), serta mengeksekusi pemblokiran darurat ber-*whitelist*.

Seluruh data dari kedua lini mengalir ke satu otak analitik (**`rapid_brain`**) dan divisualisasikan dalam satu dasbor terpadu (**`rapid_radar`**) berbasis **TypeScript (React)**.

### 1.3 Latar Belakang & Permasalahan yang Diselesaikan
1. **Analisis Log Lambat & Mahal:** Solusi SIEM komersial berbiaya tinggi, sementara skrip pemrosesan log tradisional (Python murni) memakan waktu puluhan detik hingga menit untuk jutaan baris log.
2. **Kelemahan Pemblokiran IP Statis:** Memblokir IP semata mudah diakali dengan VPN/*rotating proxy*, rawan salah blokir (*false positive*), dan langsung memberi tahu penyerang bahwa mereka terdeteksi.
3. **Kesenjangan Antara Forensik & Pencegahan Langsung:** Banyak alat keamanan memisahkan audit log historis dari pertahanan trafik *real-time*, sehingga temuan serangan lama tidak otomatis memperkuat gerbang depan.
4. **Ancaman Agen AI Penyerang:** Agen AI modern sanggup membuat *polymorphic payload* untuk menembus *Regex* statis serta memindai kode sumber secara sistematis.

### 1.4 Tujuan & Manfaat Proyek
* **Tujuan:** Menghadirkan satu platform pertahanan siber yang tangguh (*cyber resilient*), super cepat (milidetik), hemat sumber daya, dan mampu membalikkan beban biaya serangan ke pihak penyerang (termasuk agen AI).
* **Manfaat:** Memangkas waktu investigasi forensik, mencegah insiden secara otomatis di luar jam kerja, meminimalkan risiko *false positive* lewat *Adaptive Friction*, serta menyajikan metrik bisnis yang jelas bagi manajemen.

### 1.5 Target Pengguna & Ruang Lingkup
* **Target Pengguna:** Tim Keamanan Siber (*SOC Analyst / Blue Team*), *System Administrator / DevSecOps*, dan Manajemen IT.
* **Ruang Lingkup:** Pencegatan trafik HTTP/HTTPS (*reverse proxy*), *Adaptive Friction* (Wasm PoW), *Adaptive Deception / AI Tarpit*, analisis log *batch* paralel, pelacakan profil IP (GeoIP), pemblokiran lokal/Nginx, dan visualisasi dasbor. Tidak mencakup aktivitas peretasan balik (*hack-back*).

### 1.6 Filosofi Utama
Menggeser paradigma pertahanan dari **"Satpam yang Mengusir"** menjadi **"Sistem Imun & Penipu Aktif"** dengan prinsip *Asymmetric Defense*: membuat biaya serangan (waktu, CPU, dan kuota token AI) sangat mahal bagi penyerang, sementara biaya pertahanan tetap sangat murah bagi server.

---

## BAB 2 — PROJECT CONCEPT & FUNDAMENTALS

### 2.1 Konsep Siklus Tertutup (*Closed-Loop Intelligence*)
Penggabungan Lini Depan (*Real-Time*) dan Lini Belakang (*Forensic*) menciptakan umpan balik dua arah:
* **Historical-to-Live:** Temuan pola serangan atau IP berbahaya dari pemindaian jutaan log lama (`rapid_core`) disimpan ke DuckDB oleh `rapid_brain`, lalu otomatis mendorong pembaruan skor risiko ke gerbang depan (`rapid_gateway`). Jika pelaku kembali, mereka langsung masuk Zona Kuning atau Labirin Go.
* **Live-to-Forensic:** Seluruh aktivitas penyerang di gerbang depan dan jejak *Honey-Token* di Labirin Go mengalir ke DuckDB yang sama untuk diinvestigasi ulang, dilacak ISP-nya, atau diekspor sebagai bukti audit insiden.

### 2.2 Mekanisme 3 Zona Pertahanan (*Inline*)
1. **Zona Hijau (Skor Risiko 0–30 — Trafik Normal):** Diteruskan langsung ke server aplikasi asli tanpa hambatan.
2. **Zona Kuning (Skor Risiko 31–70 — *Adaptive Friction*):** Disisipi teka-teki komputasi tak terlihat (*cryptographic Proof-of-Work* via WebAssembly) bereskalasi eksponensial. Manusia tidak merasakannya (~20 ms), sedangkan bot massal dan *headless browser* AI tercekik beban CPU-nya.
3. **Zona Merah (Skor Risiko >70 atau Menyentuh *Canary/Invisible Decoy* — *Labirin Dunia Palsu*):** Koneksi dialihkan diam-diam ke replika layanan palsu (*Go AI Tarpit*) yang memperlambat respons, menyuapi data JSON/direktori palsu untuk menguras kuota token AI penyerang, dan menyisipkan **Honey-Token** pelacak.

### 2.3 Terminologi Penting

| Istilah                               | Definisi                                                                                                                                                        |
| :------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Unified Active Defense & Forensic** | Pendekatan yang menyatukan pencegatan trafik *real-time* dengan analisis log historis dalam satu basis data intelijen.                                          |
| **Canary Trap & Invisible Decoys**    | Jalur umpan (`/.env`, `/backup.sql`) serta komentar HTML/tautan tersembunyi yang berubah acak tiap sesi untuk menjebak pemindai otomatis & agen AI.             |
| **Adaptive Friction (Wasm PoW)**      | Teka-teki komputasi SHA-256 berbasis WebAssembly dengan tingkat kesulitan bereskalasi untuk memperlambat otomasi tanpa memblokir pengguna sah.                  |
| **AI Tarpit / Labirin Dunia Palsu**   | Lingkungan server tiruan yang sengaja memperlambat respons dan menyodorkan data palsu realistis guna menguras waktu dan kuota *API token* agen AI penyerang.    |
| **Honey-Token**                       | Kredensial/kunci unik palsu yang disisipkan di dalam labirin; jika dipakai kembali dari IP berbeda, sistem mengonfirmasi identitas pelaku yang sama lintas VPN. |
| **Behavioral DNA**                    | Profil pola perilaku akses (urutan *header*, jeda permintaan, sidik jari TLS *JA4*) untuk membedakan manusia dari bot/AI.                                       |

---

## BAB 3 — TECHNOLOGY STACK

Seluruh ekosistem dibagi ke dalam **4 Pilar Teknologi** yang saling melengkapi:

| Pilar | Teknologi & Library | Status Implementasi | Peran dalam Arsitektur Terpadu |
| :--- | :--- | :--- | :--- |
| **1. Rust Workspace** | **Rust**, `pyo3`, `rayon`, `regex` | **Prototipe Fase 1** (`rapid_core`) | Membaca dan mengklasifikasikan jutaan baris log historis secara paralel di semua inti CPU. |
| **1. Rust Workspace** | **Rust**, `tokio`, `axum`, `wasm-bindgen` | **Rencana Fase 2 & 3** (`rapid_gateway`, `rapid_pow`) | Gerbang *reverse proxy* 3 zona, *JA4 fingerprinting*, penyisipan *invisible decoys*, dan modul *Wasm Proof-of-Work*. |
| **2. Labyrinth Engine** | **Go (Golang)** (`net/http`, *goroutines*) | **Rencana Fase 2** (`rapid_labyrinth`) | Pabrik layanan palsu (API/Web/Admin tiruan), *AI Tarpit* penguras waktu & token, serta generator *Honey-Token*. |
| **3. Intelligence & SOAR** | **Python**, `FastAPI`, `DuckDB`, `urllib` | **Prototipe Fase 1** (`rapid_brain`) | Server API, penyimpanan forensik lokal, kueri SQL korelasi *Brute-Force*, pelacak GeoIP (`ip-api.com`), dan pemblokiran ber-*whitelist*. |
| **3. Intelligence & SOAR** | `scikit-learn` / ONNX | **Rencana Fase 3** (`rapid_brain`) | Model *Local ML* (*Isolation Forest*) untuk analisis *Behavioral DNA* dan deteksi *payload* polimorfik AI. |
| **4. Unified Dashboard** | **TypeScript**, **React**, Vite | **Prototipe Fase 1** (`rapid_radar` dasar) & **Rencana Fase 2–3** | Pusat kendali dua mode: **Forensic Hunter** (audit log & *benchmark* Rust vs Python) dan **Live Radar** (peta labirin & *AI Resources Drained*). |

---

## BAB 4 — SYSTEM ARCHITECTURE

### 4.1 Diagram Arsitektur Terpadu (*Unified Closed-Loop*)

```mermaid
flowchart LR
    User["Trafik Masuk\n(Manusia / Bot / Agen AI)"] -->|HTTP/HTTPS| GW["rapid_gateway\n(Rust Tokio/Axum + JA4)"]

    GW -->|Zona Hijau: 0-30| App["Server Aplikasi Asli"]
    GW -->|Zona Kuning: 31-70| POW["rapid_pow\n(Rust -> Wasm PoW)"]
    POW -->|Lolos| App
    POW -->|Gagal / Eskalasi| LAB
    GW -->|Zona Merah: >70 / Canary| LAB["rapid_labyrinth\n(Go AI Tarpit & Honey-Token)"]

    Logs[("File Log Historis\ndemo_kit/server_access.log")] -->|Batch Scan| CORE["rapid_core\n(Rust PyO3 + Rayon + Regex)"]

    GW -.->|Telemetri Live| BRAIN["rapid_brain\n(Python FastAPI + DuckDB\n+ Local ML + Responder)"]
    LAB -.->|Jejak Labirin & Honey-Token| BRAIN
    CORE -->|Vec Tuple via PyO3| BRAIN

    BRAIN <-->|SQL Read/Write| DB[("rapid_vault.duckdb")]
    BRAIN -->|GeoIP Lookup| GEO["ip-api.com"]
    BRAIN -->|Update Skor Risiko & Rules| GW
    BRAIN -->|Emergency Deny| NGINX[("blocked_ips.conf")]
    BRAIN <-->|REST API / WebSocket| UI["rapid_radar\n(TypeScript + React\nLive Radar & Forensic Hunter)"]
```

### 4.2 Pola Komunikasi Antar-Komponen
* **`rapid_core` ↔ `rapid_brain` (In-Process FFI):** Menggunakan **PyO3** agar transfer jutaan baris log dari Rust ke Python berjalan langsung di memori tanpa *overhead* jaringan.
* **`rapid_gateway` ↔ `rapid_labyrinth` (Internal HTTP/Proxy):** Pengalihan koneksi Zona Merah secara transparan agar penyerang tidak menyadari telah masuk ke dunia palsu.
* **`rapid_gateway` & `rapid_labyrinth` → `rapid_brain` (Async Event Stream):** Pengiriman telemetri serangan dan *Honey-Token* ke DuckDB secara asinkron agar tidak memperlambat gerbang depan.
* **`rapid_brain` ↔ `rapid_radar` (REST API & WebSocket):** Endpoint *batch* (`POST /analyze`) untuk mode Forensik dan aliran *real-time* untuk mode Live Radar.

---

## BAB 5 — PROJECT DIRECTORY STRUCTURE

Struktur *monorepo* terpadu yang menyatukan seluruh *crate* Rust di dalam satu *Cargo Workspace* bersama layanan Go, Python, dan TypeScript:

```text
rapid-defense/
├── rust-workspace/                 # Workspace induk seluruh komponen Rust
│   ├── Cargo.toml                  # Definisi anggota workspace
│   ├── rapid_core/                 # [Fase 1 - Prototipe] PyO3 + Rayon log parser & classifier
│   │   ├── Cargo.toml
│   │   └── src/lib.rs
│   ├── rapid_gateway/              # [Fase 2 - Rencana] Tokio/Axum reverse proxy, JA4, decoy injector
│   └── rapid_pow/                  # [Fase 3 - Rencana] Rust -> WebAssembly Proof-of-Work
├── rapid_labyrinth/                # [Fase 2 - Rencana] Go server dunia palsu, AI Tarpit, Honey-Token
├── rapid_brain/                    # [Fase 1+2+3] Otak Python + DuckDB + Local ML + SOAR
│   ├── main.py                     # Server FastAPI, integrasi rapid_core & DuckDB
│   ├── responder.py                # Pelacak GeoIP (ip-api.com) & pemblokiran ber-whitelist
│   ├── rapid_vault.duckdb          # Database analitik lokal (dibuat saat runtime)
│   └── blocked_ips.conf            # Daftar blokir format Nginx (dibuat saat pemblokiran)
├── rapid_radar/                    # [Fase 1+2+3] Dasbor Terpadu TypeScript (React)
│   └── src/App.tsx                 # Mode Forensic Hunter (Fase 1) & Live Radar (Fase 2-3)
└── demo_kit/                       # Data & Skrip Simulasi Presentasi
    ├── server_access.log           # Log simulasi trafik normal + serangan (Fase 1)
    └── ai_attacker_sim.py          # [Rencana] Simulator bot/agen AI untuk demo Live Radar
```

---

## BAB 6 — FEATURE DOCUMENTATION

### 6.1 Fitur Lini Belakang Forensik & SOAR (Status: Kode Prototipe Fase 1 Tersedia)

| Fitur | File Bertanggung Jawab | Cara Kerja & Output |
| :--- | :--- | :--- |
| **Pemindaian & Klasifikasi Log Paralel** | `rust-workspace/rapid_core/src/lib.rs` | Membaca file log secara paralel via `rayon::par_lines()` dan mengklasifikasikan setiap baris menjadi `CANARY_TRAP`, `SQL_INJECTION`, `PATH_TRAVERSAL`, `AUTH_FAILURE`, atau `NORMAL`. |
| **Korelasi Brute-Force & Metrik Rust** | `rapid_brain/main.py` | Mengukur waktu eksekusi Rust (`ms`), menyimpan data ke DuckDB, lalu menjalankan SQL `GROUP BY ip HAVING COUNT(*) >= 10` untuk menandai level `WASPADA` atau `KRITIS` ($> 50$). |
| **Pelacakan Profil IP & Blokir Ber-Whitelist** | `rapid_brain/responder.py` | Memeriksa `WHITELIST_IP`, mengambil Negara/Kota/ISP/ASN dari `ip-api.com` (*timeout* 3 detik), dan menulis aturan `deny <ip>;` ke `blocked_ips.conf`. |
| **Dasbor Forensic Hunter** | `rapid_radar/src/App.tsx` | Memicu `POST /analyze`, menampilkan total baris log, kecepatan mesin Rust (ms), dan tabel IP mencurigakan. |

### 6.2 Fitur Lini Depan Active Defense Anti-AI (Status: Cetak Biru Fase 2 & 3)

| Fitur | Komponen Target | Masalah yang Diselesaikan |
| :--- | :--- | :--- |
| **Gerbang 3 Zona & JA4 Fingerprinting** | `rapid_gateway` (Rust) | Mencegat trafik *real-time* dan membongkar skrip/agen AI yang menyamar sebagai *browser* biasa lewat sidik jari protokol TLS/HTTP. |
| **Invisible Decoys (Umpan Kode Sumber)** | `rapid_gateway` (Rust) | Menyisipkan komentar HTML/tautan API tersembunyi acak per sesi; hanya agen AI/pemindai otomatis yang membacanya sehingga akurasi deteksi mendekati 100%. |
| **Adaptive Friction Bereskalasi** | `rapid_pow` (Rust → Wasm) | Menahan bot dan *headless browser* AI dengan kurva kesulitan SHA-256 eksponensial (20 ms → 200 ms → 2 dtk → 10 dtk) tanpa mengganggu manusia. |
| **Labirin Dunia Palsu & AI Tarpit** | `rapid_labyrinth` (Go) | Menguras waktu dan kuota *API token* agen AI lewat respons lambat berisi direktori/JSON palsu realistis yang disisipi **Honey-Token**. |
| **Behavioral DNA & Honey-Token Tracker** | `rapid_brain` (Python + Local ML) | Mendeteksi *payload* polimorfik AI dengan *Isolation Forest* dan melacak pelaku yang berganti VPN lewat penggunaan ulang *Honey-Token*. |
| **Live Radar & AI Resources Drained** | `rapid_radar` (TypeScript) | Menampilkan peta penyerang di dalam labirin secara *live* serta penghitung estimasi waktu & token AI penyerang yang berhasil dibuang. |

---

## BAB 7 — CODE EXPLANATION

### 7.1 `rapid_core/src/lib.rs` (Rust — Prototipe Fase 1)
Mengekspor `scan_and_classify_logs(path: String)` ke Python melalui PyO3. Empat objek `Regex` dikompilasi satu kali di luar *loop* paralel agar tidak menimbulkan beban kompilasi ulang per baris:

```rust
let log_re = Regex::new(r#"^(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})"#).unwrap();
let sqli_re = Regex::new(r"(?i)(union\s+select|or\s+1=1|drop\s+table|--|')").unwrap();
let traversal_re = Regex::new(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)").unwrap();
let canary_re = Regex::new(r"(?i)(/\.env|/backup\.sql|/admin-debug|/phpmyadmin)").unwrap();
```

Prioritas klasifikasi menempatkan `CANARY_TRAP` di urutan pertama karena memiliki tingkat keyakinan niat jahat tertinggi. Kesalahan I/O dipetakan ke `PyIOError` agar dapat ditangani bersih oleh Python.

### 7.2 `rapid_brain/main.py` & `responder.py` (Python — Prototipe Fase 1)
* **`main.py`:** Mengelola koneksi DuckDB, menghitung durasi `time.perf_counter()`, dan mengeksekusi kueri agregasi *Brute-Force*.
* **`responder.py`:** Menyediakan `lacak_profil_ip(ip)` dengan blok `try...except` agar kegagalan jaringan ke API eksternal tidak menjatuhkan server, serta `blokir_ip_otomatis(ip, alasan)` dengan *guard clause* `WHITELIST_IP`.
* **Catatan Sinkronisasi Kode Review:** Sebelum menjalankan Fase 1 secara utuh, `main.py` perlu diselaraskan agar mengimpor `rapid_core` (menggantikan nama lama `sentinel_core`), memperbarui tabel `access_logs` menjadi 5 kolom (menambah `kategori`), serta memanggil `responder.py` untuk IP berstatus `KRITIS` atau `CANARY_TRAP`.

### 7.3 `rapid_radar/src/App.tsx` (TypeScript — Prototipe Fase 1)
Menggunakan `useState` bertipe ketat (`interface AncamanIP`) untuk memanggil `POST http://localhost:8000/analyze` dan merender hasil secara reaktif. Pada Fase 2–3, komponen ini akan dipecah menjadi dua tab utama: **Forensic Hunter** dan **Live Radar**.

---

## BAB 8 — DATABASE DOCUMENTATION

### 8.1 Jenis Database
**DuckDB** (`rapid_vault.duckdb`) — database analitik (*OLAP*) lokal berbasis kolom yang tertanam langsung di `rapid_brain`.

### 8.2 Entity Relationship Diagram (ERD Terpadu)
Diagram berikut menampilkan tabel `ACCESS_LOGS` (Prototipe Fase 1) beserta tabel lanjutan yang dirancang untuk menyatukan data Fase 2 & 3:

```mermaid
erDiagram
    ACCESS_LOGS {
        VARCHAR ip
        VARCHAR waktu
        INTEGER status
        VARCHAR endpoint
        VARCHAR kategori
    }

    RISK_PROFILES {
        VARCHAR ip PK
        INTEGER risk_score
        VARCHAR zone
        VARCHAR country
        VARCHAR isp
        BOOLEAN is_whitelisted
        TIMESTAMP last_seen
    }

    HONEY_TOKENS {
        VARCHAR token_id PK
        VARCHAR issued_to_ip FK
        VARCHAR decoy_type
        TIMESTAMP issued_at
        TIMESTAMP triggered_at
        VARCHAR triggered_by_ip
    }

    RISK_PROFILES ||--o{ ACCESS_LOGS : "dikorelasikan"
    RISK_PROFILES ||--o{ HONEY_TOKENS : "memicu"
```

*Catatan: Tabel `ACCESS_LOGS` sudah ada pada prototipe Fase 1 (4 kolom, perlu ditambah kolom `kategori`). Tabel `RISK_PROFILES` dan `HONEY_TOKENS` merupakan rancangan skema untuk integrasi Fase 2 & 3.*

### 8.3 Contoh Kueri Penting (Fase 1)
```sql
SELECT ip, COUNT(*) AS total_gagal,
       CASE WHEN COUNT(*) > 50 THEN 'KRITIS' ELSE 'WASPADA' END AS level
FROM access_logs
WHERE status IN (401, 403)
GROUP BY ip
HAVING COUNT(*) >= 10
ORDER BY total_gagal DESC;
```

---

## BAB 9 — SYSTEM WORKFLOW

### 9.1 Flowchart Alur Terpadu (Lini Depan + Lini Belakang)

```mermaid
flowchart TD
    subgraph Lini_Belakang["Lini Belakang: Forensic & SOAR (Fase 1)"]
        F1([Analis Klik Pindai Log]) --> F2[rapid_core Rust Baca File Paralel]
        F2 --> F3[Klasifikasi Canary/SQLi/Traversal/Auth]
        F3 --> F4[Simpan ke DuckDB & Deteksi Brute-Force]
        F4 --> F5[Pelacakan GeoIP & Update Skor Risiko]
    end

    subgraph Lini_Depan["Lini Depan: Active Defense Anti-AI (Fase 2-3)"]
        L1([Trafik Masuk ke rapid_gateway]) --> L2[Cek Skor Risiko, JA4 & Pola Akses]
        L2 -->|Skor 0-30| L3[Zona Hijau: Teruskan ke Server Asli]
        L2 -->|Skor 31-70| L4[Zona Kuning: Kirim Wasm PoW]
        L4 -->|Lolos| L3
        L4 -->|Gagal / Eskalasi| L5
        L2 -->|Skor >70 / Sentuh Decoy| L5[Zona Merah: Alihkan ke rapid_labyrinth Go]
        L5 --> L6[AI Tarpit + Sisipkan Honey-Token]
        L6 --> L7[Kirim Telemetri & Metrik Token Terkuras]
    end

    F5 -.->|Sinkronisasi Skor Risiko| L2
    L7 -.->|Simpan Bukti Forensik| F4
```

---

## BAB 10 — INSTALLATION & CONFIGURATION

### 10.1 Persyaratan Sistem
* **Rust Toolchain:** `rustc` & `cargo` (stabil terbaru) + target `wasm32-unknown-unknown` (khusus Fase 3).
* **Python:** 3.10+ beserta `venv` dan `pip`.
* **Node.js & npm:** 18+ untuk `rapid_radar`.
* **Go:** 1.21+ (khusus Fase 2 untuk `rapid_labyrinth`).

### 10.2 Langkah Menjalankan Prototipe Fase 1
```bash
# 1. Siapkan environment Python
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install maturin fastapi uvicorn duckdb

# 2. Kompilasi rapid_core (wajib --release untuk kecepatan penuh)
cd rust-workspace/rapid_core
maturin develop --release

# 3. Jalankan backend rapid_brain
cd ../../rapid_brain
uvicorn main:app --reload --port 8000

# 4. Jalankan dasbor rapid_radar (di terminal baru)
cd ../rapid_radar
npm install && npm run dev
```

### 10.3 Troubleshooting Singkat
* **Rust terasa lambat:** Pastikan build memakai `maturin develop --release`, bukan mode *debug*.
* **Modul `rapid_core` tidak ditemukan:** Pastikan `maturin` dijalankan di dalam `.venv` yang sama dengan `uvicorn`.
* **Error CORS:** Pastikan `CORSMiddleware` aktif di `rapid_brain/main.py` dan port sesuai (`8000`).

---

## BAB 11 — SECURITY & CODE QUALITY

### 11.1 Mekanisme Keamanan Saat Ini (Fase 1)
* **Keamanan Memori Rust:** Bebas *buffer overflow* dan *data race* saat memproses log mentah.
* **Whitelist IP (`responder.py`):** Mencegah penguncian tidak sengaja pada IP lokal/admin.
* **Parameterized Query:** Mencegah *SQL Injection* pada penulisan ke DuckDB.

### 11.2 Temuan Code Review & Peningkatan Wajib Sebelum Produksi
1. **CORS Terbuka (`allow_origins=["*"]`):** Harus dibatasi ke origin dasbor resmi.
2. **Validasi `file_path`:** Endpoint `POST /analyze` harus membatasi akses hanya ke direktori log yang diizinkan untuk mencegah *Path Traversal*.
3. **Autentikasi Dasbor:** Tambahkan API Key atau JWT sebelum *deployment* di jaringan kantor.
4. **HTTPS & Rate-Limit GeoIP:** Gunakan layanan GeoIP lokal (seperti MaxMind GeoLite2 `.mmdb`) atau HTTPS dengan *caching* agar tidak bergantung pada HTTP polos `ip-api.com`.

---

## BAB 12 — TESTING & VALIDATION

> **Status Pengujian:** Belum ada hasil eksekusi pengujian otomatis (*unit/integration test*) yang dijalankan secara aktual. Tabel berikut adalah rencana validasi yang harus dijalankan per fase.

| Fase | Skenario Pengujian | Metode | Expected Output |
| :--- | :--- | :--- | :--- |
| **Fase 1** | Klasifikasi log berisi `/.env`, `UNION SELECT`, `../../etc/passwd`, `401`. | `cargo test` | Terklasifikasi tepat sebagai `CANARY_TRAP`, `SQL_INJECTION`, `PATH_TRAVERSAL`, `AUTH_FAILURE`. |
| **Fase 1** | *Benchmark* 1 juta baris log (`rapid_core` vs Python `re`). | Skrip Benchmark | `rapid_core --release` jauh lebih cepat (orde milidetik vs belasan detik). |
| **Fase 1** | Pemblokiran IP di `WHITELIST_IP` (`127.0.0.1`). | `pytest` | Status `"DIABAIKAN"`, tidak menulis ke `blocked_ips.conf`. |
| **Fase 2** | Simulasi akses ke *Invisible Decoy* oleh skrip bot. | Integration Test | Trafik dialihkan diam-diam ke `rapid_labyrinth` (Go) dan *Honey-Token* tercatat di DuckDB. |
| **Fase 3** | Simulasi 500 permintaan cepat oleh skrip otomatis. | Load Test | `rapid_pow` menaikkan kesulitan *Proof-of-Work* secara eksponensial tanpa memutus sesi normal. |

---

## BAB 13 — PROJECT LIMITATIONS

1. **Ketergantungan RAM pada `fs::read_to_string` (Fase 1):** Membaca seluruh file log sekaligus ke memori; untuk file puluhan gigabyte perlu diganti `BufReader` atau `memmap2`.
2. **Skala Single-Node:** DuckDB ideal untuk skala satu server hingga menengah, belum untuk klaster ribuan server secara langsung.
3. **Keterbatasan GeoIP di Balik VPN/Tor:** Alamat fisik asli di balik VPN tidak dapat ditembus; mitigasi dilakukan lewat pelacakan *Honey-Token* (Fase 2) dan *Threat Intelligence*.
4. **Status Implementasi Bertahap:** Komponen Fase 2 (`rapid_gateway`, `rapid_labyrinth`) dan Fase 3 (`rapid_pow`, *Local ML*) saat ini masih berupa cetak biru arsitektur.

---

## BAB 14 — FUTURE DEVELOPMENT & ROADMAP

Pengembangan proyek dibagi menjadi **3 Fase Modular** agar setiap tahap menghasilkan sistem yang langsung berjalan dan siap didemokan:

* **Fase 1 — Fondasi Forensik & Otak Data (Prioritas Segera):**
  * Menyelaraskan `rapid_core` (5 kolom) dengan `rapid_brain/main.py` dan `responder.py`.
  * Membuat generator 1 juta baris log simulasi (`demo_kit/generate_logs.py`).
  * Melengkapi tab **Forensic Hunter** di `rapid_radar` dengan tombol pembanding *Rust vs Python* dan *Kartu Pelaku*.
* **Fase 2 — Gerbang Aktif & Labirin Dunia Palsu:**
  * Membangun `rapid_gateway` (Rust `Tokio`/`Axum`) sebagai *reverse proxy* 3 zona.
  * Membangun `rapid_labyrinth` (Go) untuk *AI Tarpit*, replika API palsu, dan generator *Honey-Token*.
  * Menghubungkan siklus umpan balik dua arah antara `rapid_gateway`, `rapid_labyrinth`, dan DuckDB.
* **Fase 3 — Penguatan Anti-AI & Skala Enterprise:**
  * Mengompilasi `rapid_pow` (Rust → Wasm) untuk *Adaptive Friction* bereskalasi.
  * Menambahkan *JA4 Fingerprinting*, *Invisible Decoys*, model *Local ML* (*Behavioral DNA*), serta panel **AI Attacker Resources Drained** di tab **Live Radar**.
  * Menyiapkan opsi migrasi penyimpanan dari DuckDB ke **ClickHouse** atau integrasi **eBPF** untuk skala *enterprise*.

---

## BAB 15 — CONCLUSION

Dengan menggabungkan **Lini Belakang Forensik (v1)** dan **Lini Depan Active Defense Anti-AI (v2)**, **R.A.P.I.D.** (*Resilient Automated Prevention & Intrusion Defense*) berevolusi menjadi platform pertahanan siber terpadu yang sangat kuat secara konseptual maupun teknis.

Pendekatan poliglot (**Rust + Go + Python/DuckDB + TypeScript/Wasm**) memastikan setiap lapisan bekerja pada efisiensi tertingginya, sementara strategi pembangunan **3 Fase Modular** memungkinkan proyek ini langsung memberikan hasil nyata sejak Fase 1 sebelum berkembang penuh menjadi perisai aktif Anti-AI.