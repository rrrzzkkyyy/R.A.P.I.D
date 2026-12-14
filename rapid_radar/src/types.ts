export interface HealthStatus {
  status: string;
  service: string;
  rust_core_loaded: boolean;
  default_log_exists: boolean;
}

export interface ThreatBreakdown {
  CANARY_TRAP: number;
  SQL_INJECTION: number;
  PATH_TRAVERSAL: number;
  AUTH_FAILURE: number;
}

export interface IpProfile {
  country: string;
  city: string;
  isp: string;
  asn: string;
}

export interface TopThreat {
  ip: string;
  total_threats: number;
  breakdown: ThreatBreakdown;
  risk_score: number;
  level: "KRITIS" | "TINGGI" | "WASPADA" | string;
  profile: IpProfile;
  action_status: "MONITORED" | "DRY_RUN_BLOCKED" | "BLOCKED" | string;
  blocked_reason: string;
}

export interface ThreatEvent {
  ip: string;
  timestamp: string;
  status: number;
  request: string;
  category: string;
}

export interface ScanHistoryItem {
  scanned_at: string;
  engine: string;
  total_lines: number;
  threat_count: number;
  duration_ms: number;
}

export interface ThreatsResponse {
  category_summary: Record<string, number>;
  top_threats: TopThreat[];
  recent_events: ThreatEvent[];
  scan_history: ScanHistoryItem[];
}

export interface ScanResponse {
  engine: string;
  file: string;
  total_lines: number;
  threat_count: number;
  duration_ms: number;
  category_counts: Record<string, number>;
  top_threats: TopThreat[];
  recent_events: ThreatEvent[];
}

export interface BenchmarkResponse {
  file: string;
  total_lines: number;
  threat_count: number;
  rust_ms: number;
  python_ms: number;
  speedup_factor: number;
  category_counts: Record<string, number>;
  top_threats: TopThreat[];
  recent_events: ThreatEvent[];
}

export interface BlockResponse {
  status: string;
  ip: string;
  message: string;
  dry_run: boolean;
}