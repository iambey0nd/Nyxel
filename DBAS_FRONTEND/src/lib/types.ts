// Types matching DBAS_Engine/server.py's actual response shapes.

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info'

export type ScanStatus = 'idle' | 'running' | 'completed' | 'failed' | 'stopped'

export interface ModuleStatus {
  name: string
  status: 'Queued' | 'Running' | 'Completed' | 'Stopped' | 'Not Implemented' | 'Always Active'
  progress: number
}

export interface Finding {
  id: number
  sev: Severity | string
  title: string
  endpoint: string
  module: string
}

export interface ScanStartRequest {
  target: string
  username?: string
  password?: string
  protected_url?: string
  logout_url?: string
  intelligent_mode?: boolean
  scan_mode?: 'DAST' | 'SAST'
  modules?: string[]
  authorization_path?: string
  confirm_authorized?: string
  session_cookie?: string
  secondary_session_cookie?: string
  jwt_token?: string
  jwt_cookie_name?: string
  ssrf_callback_url?: string
  codebase_filename?: string
}

export interface ScanStatusResponse {
  status: ScanStatus
  progress: number
  findings: Finding[]
  modules: ModuleStatus[]
  target: string
  intelligent_mode: boolean
  error: string | null
  traffic: Array<{ t: string; m: string; ep: string; s: number; ms: number; sz: string; mod: string }>
  timeline: Array<{ name: string; ts: string; dur: string; pct: number; status: string }>
  metrics: {
    requests: number
    endpoints: number
    throughput: number
    latency: number
  }
}

export interface CvssCompliance {
  [framework: string]: string[]
}

export interface Remediation {
  title: string
  steps: string[]
  references: string[]
}

export interface ReportFinding {
  name: string
  module: string
  metric: string
  severity: Severity | string
  cvss_score: number
  cvss_vector: string
  cwe: string
  description: string
  remediation: Remediation
  compliance: CvssCompliance
}

export interface ComplianceControl {
  finding_count: number
  max_severity: Severity | string
  finding_names: string[]
}

export interface ComplianceFramework {
  label: string
  controls: Record<string, ComplianceControl>
}

export interface ExecutiveSummary {
  total_findings: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  risk_rating: string
  summary_text: string
  compliance_coverage: Record<string, ComplianceFramework>
}

export interface HistoryEntry {
  scan_id: string
  target: string
  timestamp: string
  scan_duration_seconds: number
  summary: ExecutiveSummary
  findings: ReportFinding[]
  operator: string
  scope: string
  // Absent on scans run before this field existed.
  modules_run?: string[]
  // Only present for Code Review (SAST) scans launched via upload.
  codebase_filename?: string | null
  report_pdf?: string
  poc_pdf?: string
  remediation_pdf?: string
}

export interface RequestData {
  url?: string
  method?: string
  headers?: Record<string, string>
  data?: Record<string, unknown> | string
  cookies?: Record<string, string>
}

export interface PocEntry {
  vulnerability: string
  metric: string
  severity: Severity | string
  cvss_score: number
  request_data: RequestData
  sh_content: string
  py_content: string
}

// Keyed by module display name (e.g. "SQ Li Scanner").
export type PocReport = Record<string, PocEntry[]>

export type Role = 'admin' | 'analyst' | 'viewer'

export interface AuthUser {
  id: string
  email: string
  name: string
  role: Role
  is_active: boolean
  created_at: string
}

export interface InviteEntry {
  id: string
  email: string
  role: Role
  invited_by: string | null
  created_at: string
  expires_at: string
  accepted: boolean
  token?: string
}

export interface SystemStats {
  cpu_percent: number
  memory_used_gb: number
  memory_total_gb: number
  memory_percent: number
  error?: string
}

export interface KnowledgeEntry {
  name: string
  title: string
  severity: Severity | string
  cvss_score: number
  cvss_vector: string
  cwe: string
  description: string
  business_impact: string
  steps: string[]
  references: string[]
}

export interface ChatMessage {
  role: 'user' | 'model'
  text: string
}

export interface DiscoveredAsset {
  url: string
  forms: number
  has_query_params: boolean
  internal_links: number
  external_links: number
  scan_target: string
  last_seen: string
}

// The full set of DAST module names the backend can register, grouped for
// the New Scan page's module picker. Keep in sync with server.py's dast_map.
// The SAST modules the backend can register for a Code Review scan (see
// server.py's sast_map). Several display names in that map alias to the
// same underlying module class -- only listing the two distinct ones here
// rather than presenting fake-separate toggles for what's really one scan.
export const SAST_MODULE_GROUPS: { label: string; modules: string[] }[] = [
  {
    label: 'Static Analysis',
    modules: ['Codebase Scanner', 'SCA Dependency Scanner'],
  },
]

export const DAST_MODULE_GROUPS: { label: string; modules: string[] }[] = [
  {
    label: 'Reconnaissance',
    modules: ['Automated Reconnaissance'],
  },
  {
    label: 'Injection & Access Control',
    modules: ['SQL Injection Scanner', 'XSS Scanner', 'IDOR Tester', 'LFI Tester', 'Open Redirect Checker'],
  },
  {
    label: 'Web Perimeter',
    modules: ['CORS Misconfiguration Checker', 'SSRF Tester', 'HTTP Smuggling Tester', 'File Upload Tester'],
  },
  {
    label: 'Authentication & Sessions',
    modules: ['Credential Stuffing Tester', 'Dictionary Attack', 'Rainbow Table Attack', 'Session Security Tester', 'JWT Tester'],
  },
  {
    label: 'Bot & Abuse Defenses',
    modules: ['Bot Detection Evaluator', 'API Abuse Tester', 'Fairness Under Pressure', 'Distributed Attack Assessor'],
  },
]
