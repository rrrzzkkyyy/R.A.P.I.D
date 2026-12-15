import { useEffect, useState } from "react";
import "./App.css";
import type {
  BenchmarkResponse,
  BlockResponse,
  HealthStatus,
  ScanResponse,
  ThreatEvent,
  ThreatsResponse,
  TopThreat,
} from "./types";

const API_BASE = "http://127.0.0.1:8000";

export default function App() {
  const [activeTab, setActiveTab] = useState<"forensic" | "live">("forensic");
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [dryRun, setDryRun] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(false);
  const [initialLoading, setInitialLoading] = useState<boolean>(true);
  const [blockingIp, setBlockingIp] = useState<string | null>(null);

  const [totalLines, setTotalLines] = useState<number>(0);
  const [threatCount, setThreatCount] = useState<number>(0);
  const [rustMs, setRustMs] = useState<number | null>(null);
  const [pythonMs, setPythonMs] = useState<number | null>(null);
  const [speedup, setSpeedup] = useState<number | null>(null);
  const [categories, setCategories] = useState<Record<string, number>>({});
  const [topThreats, setTopThreats] = useState<TopThreat[]>([]);
  const [recentEvents, setRecentEvents] = useState<ThreatEvent[]>([]);

  const [notice, setNotice] = useState<{ type: "info" | "error"; text: string } | null>(null);

  const loadInitialData = async () => {
    setInitialLoading(true);
    try {
      const [healthRes, threatsRes] = await Promise.all([
        fetch(`${API_BASE}/api/health`),
        fetch(`${API_BASE}/api/threats`),
      ]);

      if (healthRes.ok) {
        setHealth((await healthRes.json()) as HealthStatus);
      } else {
        setHealth(null);
      }

      if (threatsRes.ok) {
        const data = (await threatsRes.json()) as ThreatsResponse;
        setCategories(data.category_summary);
        setTopThreats(data.top_threats);
        setRecentEvents(data.recent_events);

        const lastRust = data.scan_history.find((s) => s.engine === "rust");
        const lastPy = data.scan_history.find((s) => s.engine === "python");
        if (lastRust) {
          setTotalLines(lastRust.total_lines);
          setThreatCount(lastRust.threat_count);
          setRustMs(lastRust.duration_ms);
        }
        if (lastPy) {
          setPythonMs(lastPy.duration_ms);
        }
        if (lastRust && lastPy && lastRust.duration_ms > 0) {
          setSpeedup(Number((lastPy.duration_ms / lastRust.duration_ms).toFixed(2)));
        }
      } else {
        throw new Error(`HTTP ${threatsRes.status}`);
      }
    } catch {
      setHealth(null);
      setNotice({
        type: "error",
        text: "Tidak dapat terhubung ke rapid_brain di http://127.0.0.1:8000. Pastikan server Uvicorn sedang berjalan.",
      });
    } finally {
      setInitialLoading(false);
    }
  };

  useEffect(() => {
    void loadInitialData();
  }, []);

  useEffect(() => {
    document.documentElement.lang = "id";
    document.title = "R.A.P.I.D. Radar | SOC Console";
  }, []);

  const handleRustScan = async () => {
    setLoading(true);
    setNotice(null);
    try {
      const res = await fetch(`${API_BASE}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ engine: "rust" }),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as ScanResponse;
      setTotalLines(data.total_lines);
      setThreatCount(data.threat_count);
      setRustMs(data.duration_ms);
      setCategories(data.category_counts);
      setTopThreats(data.top_threats);
      setRecentEvents(data.recent_events);
      setNotice({
        type: "info",
        text: `Pemindaian rapid_core (Rust) selesai: ${data.total_lines.toLocaleString()} baris diproses dalam ${data.duration_ms} ms.`,
      });
    } catch (err) {
      setNotice({
        type: "error",
        text: `Gagal memindai log: ${err instanceof Error ? err.message : "Unknown error"}`,
      });
    } finally {
      setLoading(false);
    }
  };

  const handleBenchmark = async () => {
    setLoading(true);
    setNotice({
      type: "info",
      text: "Menjalankan benchmark 1 juta baris log (Rust vs Python murni)... Mohon tunggu beberapa detik.",
    });
    try {
      const res = await fetch(`${API_BASE}/api/benchmark`, { method: "POST" });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as BenchmarkResponse;
      setTotalLines(data.total_lines);
      setThreatCount(data.threat_count);
      setRustMs(data.rust_ms);
      setPythonMs(data.python_ms);
      setSpeedup(data.speedup_factor);
      setCategories(data.category_counts);
      setTopThreats(data.top_threats);
      setRecentEvents(data.recent_events);
      setNotice({
        type: "info",
        text: `Benchmark selesai! Rust (${data.rust_ms} ms) unggul ${data.speedup_factor}x lebih cepat dari Python murni (${data.python_ms} ms).`,
      });
    } catch (err) {
      setNotice({
        type: "error",
        text: `Gagal menjalankan benchmark: ${err instanceof Error ? err.message : "Unknown error"}`,
      });
    } finally {
      setLoading(false);
    }
  };

  const handleBlockIp = async (threat: TopThreat) => {
    setBlockingIp(threat.ip);
    try {
      const reason = `Terdeteksi ${threat.total_threats} anomali (${threat.level})`;
      const res = await fetch(`${API_BASE}/api/respond/block`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ip: threat.ip,
          reason,
          dry_run: dryRun,
        }),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const result = (await res.json()) as BlockResponse;
      setNotice({ type: "info", text: result.message });
      await loadInitialData();
    } catch (err) {
      setNotice({
        type: "error",
        text: `Gagal memproses isolasi IP: ${err instanceof Error ? err.message : "Unknown error"}`,
      });
    } finally {
      setBlockingIp(null);
    }
  };

  const maxBenchMs = Math.max(rustMs ?? 0, pythonMs ?? 0, 1);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-kicker"><span className="brand-mark" aria-hidden="true">R</span> OPERATIONS / SECURITY INTELLIGENCE</div>
          <h1>
            R.A.P.I.D. <span>RADAR</span>
          </h1>
          <p>Resilient Automated Prevention &amp; Intrusion Defense / Unified SOC Console</p>
        </div>

        <div className="topbar-right">
          <div className={`status-pill ${health?.status === "online" ? "online" : "offline"}`} role="status">
            <span className="dot" />
            {health?.status === "online"
              ? `Brain online / Rust Core ${health.rust_core_loaded ? "aktif" : "nonaktif"}`
              : initialLoading ? "Memeriksa koneksi..." : "Brain offline"}
          </div>

          <div className="tabs" role="group" aria-label="Pilih tampilan radar">
            <button
              className={`tab-btn ${activeTab === "forensic" ? "active" : ""}`}
              aria-pressed={activeTab === "forensic"}
              onClick={() => setActiveTab("forensic")}
            >
              Forensik
            </button>
            <button
              className={`tab-btn ${activeTab === "live" ? "active" : ""}`}
              aria-pressed={activeTab === "live"}
              onClick={() => setActiveTab("live")}
            >
              Radar langsung, segera hadir
            </button>
          </div>
        </div>
      </header>

      <main>
      {notice && <div className={`alert-banner ${notice.type}`} role="status" aria-live="polite">{notice.text}</div>}

      {activeTab === "forensic" ? (
        <>
          <section className="control-bar">
            <div className="action-group">
              <button className="btn btn-primary" onClick={handleRustScan} disabled={loading}>
                {loading ? "Memproses..." : "Pindai Cepat"}
              </button>
              <button className="btn btn-accent" onClick={handleBenchmark} disabled={loading}>
                {loading ? "Menjalankan benchmark..." : "Benchmark Rust vs Python"}
              </button>
            </div>

            <label className="toggle-wrap">
              <input
                type="checkbox"
                checked={dryRun}
                onChange={(e) => setDryRun(e.target.checked)}
              />
              <span>
                <strong>Mode Dry-Run</strong> ({dryRun ? "Simulasi Aman" : "Tulis blocked_ips.conf"})
              </span>
            </label>
          </section>

          <section className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Total Baris Log Diproses</div>
              <div className="kpi-value">{totalLines.toLocaleString()}</div>
              <div className="kpi-sub">Gudang forensik DuckDB lokal</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Total Event Ancaman</div>
              <div className="kpi-value">{threatCount.toLocaleString()}</div>
              <div className="kpi-sub">Canary, SQLi, Traversal &amp; Auth Fail</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Kecepatan Mesin Rust</div>
              <div className="kpi-value">{rustMs !== null ? `${rustMs} ms` : "Belum diukur"}</div>
              <div className="kpi-sub">PyO3 + Rayon Multi-Core</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Keunggulan vs Python</div>
              <div className="kpi-value">{speedup !== null ? `${speedup}x` : "Belum diukur"}</div>
              <div className="kpi-sub">
                {pythonMs !== null ? `Baseline Python: ${pythonMs} ms` : "Jalankan perbandingan untuk mengukur"}
              </div>
            </div>
          </section>

          {rustMs !== null && pythonMs !== null && (
            <section className="panel">
              <div className="panel-header">
                <h2>Perbandingan Performa Eksekusi (1 Juta Baris Log)</h2>
                <span className="badge BLOCKED">Rust {speedup}x Lebih Cepat</span>
              </div>
              <div className="benchmark-bars">
                <div className="bar-row">
                  <div className="bar-meta">
                    <span>rapid_core (Rust + Rayon)</span>
                    <strong>{rustMs} ms</strong>
                  </div>
                  <div className="bar-track">
                    <div
                      className="bar-fill rust"
                      style={{ width: `${Math.max(4, (rustMs / maxBenchMs) * 100)}%` }}
                    />
                  </div>
                </div>
                <div className="bar-row">
                  <div className="bar-meta">
                    <span>Python Murni (Baseline Regex)</span>
                    <strong>{pythonMs} ms</strong>
                  </div>
                  <div className="bar-track">
                    <div
                      className="bar-fill python"
                      style={{ width: `${(pythonMs / maxBenchMs) * 100}%` }}
                    />
                  </div>
                </div>
              </div>

              <div className="category-strip">
                {Object.entries(categories).map(([cat, count]) => (
                  <div className="cat-chip" key={cat}>
                    {cat}
                    <strong>{count.toLocaleString()}</strong>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="panel">
            <div className="panel-header">
              <h2>Kartu Profil Pelaku &amp; Respons Otomatis (SOAR)</h2>
              <span>
                Data GeoIP/ISP dan status respons dari API
              </span>
            </div>

            {topThreats.length === 0 ? (
              <p>{initialLoading ? "Memuat profil ancaman dari rapid_brain..." : "Belum ada profil ancaman. Jalankan pemindaian log untuk mengisi daftar ini."}</p>
            ) : (
              <div className="attacker-grid">
                {topThreats.map((item) => (
                  <div className="attacker-card" key={item.ip}>
                    <div className="attacker-top">
                      <span className="attacker-ip">{item.ip}</span>
                      <span className={`badge ${item.level}`}>
                        {item.level} / Skor {item.risk_score}
                      </span>
                    </div>

                    <div className="attacker-meta">
                      <span>
                        Lokasi:{" "}
                        <strong>
                          {item.profile.city}, {item.profile.country}
                        </strong>
                      </span>
                      <span>
                        ISP / ASN: <strong>{item.profile.isp}</strong> ({item.profile.asn})
                      </span>
                    </div>

                    <div className="mini-stats">
                      <span>Canary Trap: <strong>{item.breakdown.CANARY_TRAP}</strong></span>
                      <span>SQL Injection: <strong>{item.breakdown.SQL_INJECTION}</strong></span>
                      <span>Path Traversal: <strong>{item.breakdown.PATH_TRAVERSAL}</strong></span>
                      <span>Auth Failure: <strong>{item.breakdown.AUTH_FAILURE}</strong></span>
                    </div>

                    <div className="attacker-footer">
                      <span className={`badge ${item.action_status}`}>
                        {item.action_status}
                      </span>
                      <button
                        className="btn btn-danger"
                        disabled={blockingIp === item.ip}
                        onClick={() => handleBlockIp(item)}
                      >
                        {blockingIp === item.ip
                          ? "Memproses..."
                          : dryRun
                            ? "Simulasi Blokir"
                            : "Blokir IP"}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2>Jejak Insiden Forensik Terbaru</h2>
              <span>
                {recentEvents.length} bukti terbaru dari DuckDB
              </span>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Waktu</th>
                    <th>Alamat IP</th>
                    <th>Kategori</th>
                    <th>HTTP</th>
                    <th>Payload / Request</th>
                  </tr>
                </thead>
                <tbody>
                  {recentEvents.map((ev, idx) => (
                    <tr key={`${ev.timestamp}-${ev.ip}-${idx}`}>
                      <td className="mono" data-label="Waktu">{ev.timestamp}</td>
                      <td className="mono" data-label="Alamat IP">{ev.ip}</td>
                      <td data-label="Kategori">
                        <span className={`badge ${ev.category}`}>{ev.category}</span>
                      </td>
                      <td className="mono" data-label="HTTP">{ev.status}</td>
                      <td className="mono" data-label="Payload / Request">{ev.request}</td>
                    </tr>
                  ))}
                  {recentEvents.length === 0 && (
                    <tr><td colSpan={5} data-label="Status">{initialLoading ? "Memuat bukti insiden..." : "Belum ada bukti insiden. Jalankan pemindaian untuk memuat catatan terbaru."}</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : (
        <section className="panel">
          <div className="panel-header">
            <h2>Radar langsung</h2>
            <span className="badge WASPADA">Segera hadir · layanan belum tersedia</span>
          </div>
          <p style={{ color: "#94a3b8", marginTop: 0 }}>
            Aliran trafik langsung belum tersedia. Tampilan ini menunggu layanan <code>rapid_gateway</code>
            dan <code>rapid_labyrinth</code>; data belum ditampilkan sampai integrasi siap.
          </p>
          <div className="zone-grid">
            <div className="zone-card green">
              <h3>Zona hijau · skor 0 sampai 30</h3>
              <p>Trafik berisiko rendah diteruskan ke server asal.</p>
            </div>
            <div className="zone-card yellow">
              <h3>Zona kuning · skor 31 sampai 70</h3>
              <p>
                Trafik mencurigakan dapat menerima tantangan Proof-of-Work WebAssembly dari <code>rapid_pow</code>.
              </p>
            </div>
            <div className="zone-card red">
              <h3>Zona merah · skor di atas 70</h3>
              <p>
                Trafik berisiko tinggi direncanakan untuk diarahkan ke layanan tarpit Go dan data umpan.
              </p>
            </div>
          </div>
        </section>
      )}
      </main>
    </div>
  );
}
