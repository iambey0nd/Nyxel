// Types matching DBAS_Engine/server.py's actual response shapes.

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info'

export type ScanStatus = 'idle' | 'queued' | 'running' | 'completed' | 'failed' | 'stopped'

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
  scan_mode?: 'DAST' | 'SAST' | 'CONTAINER' | 'NETWORK'
  modules?: string[]
  authorization_path?: string
  confirm_authorized?: string
  session_cookie?: string
  secondary_session_cookie?: string
  jwt_token?: string
  jwt_cookie_name?: string
  ssrf_callback_url?: string
  codebase_filename?: string
  llm_validate?: boolean
  llm_provider?: 'anthropic' | 'groq' | 'ollama'
  llm_model?: string
  /** From api.uploadApiSpec; web app pentests only. */
  openapi_spec_id?: string
  scan_depth?: ScanDepthId
  /** Send the workspace's X-Nyxel-Scan allowlist header (default true). */
  use_scan_header?: boolean
  extra_headers?: Record<string, string>
}

export type ScanDepthId = 'quick' | 'standard' | 'deep'

export interface ScanDepth {
  label: string
  description: string
  modules: string[]
  max_pages: number
}

export interface LlmStatus {
  anthropic: boolean
  groq: boolean
  ollama: boolean
}

export interface ScanStatusResponse {
  status: ScanStatus
  /** 1 = next to start. Only while queued. */
  queue_position?: number | null
  progress: number
  findings: Finding[]
  modules: ModuleStatus[]
  target: string
  codebase_filename?: string | null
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
  // Stable identity for this finding GROUP (same name+module+severity) on
  // this target, independent of timestamp/scan_id -- what "mark as false
  // positive" suppresses. Absent on reports generated before this field
  // existed.
  fingerprint?: string
  cvss_score: number
  cvss_vector: string
  cwe: string
  description: string
  // How this finding was actually established (0-100) -- an authoritative
  // external CVE-database match, a confirmed exploit/behavior observation,
  // a probabilistic signal (service fingerprinting, timing), or a static
  // pattern match with no dynamic confirmation. See cvss_scorer.py's
  // _default_confidence(). Absent on older reports generated before this
  // field existed.
  confidence?: number
  remediation: Remediation
  compliance: CvssCompliance
  /** Present only when the scan ran with AI validation. */
  ai_validation?: AiValidation | null
}

export type AiVerdict = 'CONFIRMED' | 'FALSE_POSITIVE' | 'NEEDS_FOLLOW_UP' | 'UNCERTAIN' | 'UNVALIDATED'

export interface AiValidation {
  verdict: AiVerdict
  reasoning: string
  /** For a ruled-out finding: what protects it, and where the evidence shows it. */
  blocking_control?: string
  suggested_severity?: string | null
  severity_disputed?: boolean
  severity_rationale?: string
  next_step?: string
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
  // Findings previously marked false-positive/accepted-risk for this
  // target that were hidden from this summary. Absent on reports
  // generated before this field existed.
  suppressed_findings?: number
  summary_text: string
  compliance_coverage: Record<string, ComplianceFramework>
}

export type SuppressionStatus = 'false_positive' | 'accepted_risk'

export interface SuppressionEntry {
  fingerprint: string
  vuln_name: string
  module: string
  severity: Severity | string
  status: SuppressionStatus
  note: string
  created_by: string | null
  created_at: string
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
  /** What each module sent test requests to. Absent on older scans. */
  coverage?: Record<string, ModuleCoverage>
  /** Why this scan's results may be incomplete. */
  scan_caveats?: string[]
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

export interface Workspace {
  id: string
  name: string
  created_at: string | null
}

export interface AuthUser {
  id: string
  email: string
  name: string
  role: Role
  is_active: boolean
  /** SaaS mode requires a verified email before scanning. */
  email_verified: boolean
  workspace: Workspace | null
  created_at: string
  /** Hosted mode: an operator who can see every workspace. Only on /api/auth/me. */
  is_platform_admin?: boolean
}

export interface SetupStatus {
  setup_required: boolean
  mode: 'saas' | 'selfhosted'
  /** Public sign-up (SaaS mode, once the first admin exists). */
  signup_enabled: boolean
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

export type DomainVerificationMethod = 'dns' | 'file' | 'meta'

export interface DomainEntry {
  id: string
  hostname: string
  owner: string | null
  verification_token: string
  verification_method: DomainVerificationMethod | null
  verified: boolean
  verified_at: string | null
  created_at: string
}

export interface DomainVerifyResult extends DomainEntry {
  check_passed: boolean
  message: string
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

export interface DiscoveredAsset {
  url: string
  forms: number
  has_query_params: boolean
  internal_links: number
  external_links: number
  scan_target: string
  last_seen: string
}

export type Reachability = 'imported' | 'not_imported' | 'unknown'

export interface SupplyChainDependency {
  library: string
  version: string
  cve: string
  severity: Severity | string
  description: string
  manifest_file: string
  fixed_version: string | null
  is_direct: boolean
  introduced_by: string | null
  reachability: Reachability
  scan_id: string
  scan_target: string
  scan_label?: string
  last_seen: string
}

export interface ModuleInfo {
  name: string
  description: string
}

// The SAST modules the backend can register for a Code Review scan (see
// server.py's sast_map). Several display names in that map alias to the
// same underlying module class -- only listing the two distinct ones here
// rather than presenting fake-separate toggles for what's really one scan.
// Like the DAST catalogue below, this is presentational: every module runs
// on every code review, so it explains what each does rather than offering
// a per-module toggle.
export const SAST_MODULE_GROUPS: { label: string; modules: ModuleInfo[] }[] = [
  {
    label: 'Static Analysis',
    modules: [
      {
        name: 'Codebase Scanner',
        description:
          'Runs Semgrep-backed static analysis plus a built-in secret scanner over your source to find code-level vulnerabilities — SQL injection, command injection, insecure deserialization, unsafe XSS sinks, and the like — along with hardcoded credentials and API keys.',
      },
      {
        name: 'SCA Dependency Scanner',
        description:
          'Software Composition Analysis: audits the project’s declared dependencies against known-vulnerability databases and flags any package version with a published CVE, so you catch risk you inherited rather than wrote.',
      },
    ],
  },
]

// The full set of DAST module names the backend can register, grouped for
// the New Scan page's module catalogue. Keep in sync with server.py's
// dast_map.
// Every module in this catalogue runs on every DAST scan -- there is no
// per-module opt in/out. A meaningful pentest surfaces every class of
// exposure, so the tool always runs the full battery (recon-driven
// filtering still skips a module when the target has no surface for it,
// e.g. no forms -> no SQLi probing, but that's automatic, not a user
// toggle). This structure is presentational: it tells the user what will
// run and what each stage looks for.
export const DAST_MODULE_GROUPS: { label: string; modules: ModuleInfo[] }[] = [
  {
    label: 'Reconnaissance',
    modules: [
      {
        name: 'Automated Reconnaissance',
        description:
          'Crawls the target and maps its attack surface — pages, forms, input parameters, JavaScript-declared endpoints — and fingerprints the tech stack and any WAF. Runs first on every scan; every other module tests the surface it discovers.',
      },
    ],
  },
  {
    label: 'Injection & Access Control',
    modules: [
      {
        name: 'SQL Injection Scanner',
        description:
          'Tests URL parameters and form fields for SQL injection using error-based, boolean-blind, and time-based techniques across MySQL, PostgreSQL, MSSQL, Oracle, and other engines. Read-only probes — never modifies data.',
      },
      {
        name: 'XSS Scanner',
        description:
          'Tests reflected cross-site scripting in URL parameters and forms, and confirms a payload actually executes in the page rather than just being echoed back — so it reports real XSS, not harmless reflections.',
      },
      {
        name: 'IDOR Tester',
        description:
          'Probes for Insecure Direct Object References — reaching another user’s records by manipulating IDs in requests. Strongest when a second account’s session is supplied, so it can prove cross-user access.',
      },
      {
        name: 'Privilege Escalation Tester',
        description:
          'Checks for vertical privilege escalation — whether admin/management functionality is reachable without proper authorization. Flags anything reachable with no login at all as a confirmed finding, and anything reachable with the scan’s own session as worth manually confirming isn’t already an admin account.',
      },
      {
        name: 'LFI Tester',
        description:
          'Local File Inclusion and path traversal — attempts to read server-side files (e.g. /etc/passwd, config files) through parameters that build file paths from user input.',
      },
      {
        name: 'Open Redirect Checker',
        description:
          'Checks redirect parameters for unvalidated destinations that could bounce a user to an attacker-controlled site — the mechanism behind many phishing and OAuth-token-theft chains.',
      },
      {
        name: 'Command Injection Tester',
        description:
          'Tests URL parameters and form fields for OS command injection using a marker-based technique (injects a shell metacharacter sequence that echoes a unique random marker, confirming real execution rather than input reflection) and time-based blind detection for parameters that produce no visible output.',
      },
      {
        name: 'LDAP Injection Tester',
        description:
          'Tests URL parameters and form fields for LDAP injection — unsanitized input reaching a directory-backed login or search filter — via directory-library error disclosure and boolean-based blind detection.',
      },
      {
        name: 'XPath Injection Tester',
        description:
          'Tests URL parameters and form fields for XPath injection — unsanitized input reaching an XML-backed query — via XML-library error disclosure and boolean-based blind detection.',
      },
      {
        name: 'SSTI Tester',
        description:
          'Tests parameters and form fields for server-side template injection (Jinja2, Twig, Freemarker, ERB and others) by sending arithmetic in each engine’s syntax and checking the result comes back computed — usually a path to remote code execution.',
      },
      {
        name: 'NoSQL Injection Tester',
        description:
          'Tests for MongoDB-style operator injection ($ne, $eq, unknown operators) in query strings and JSON form bodies — the classic NoSQL login bypass and data exposure.',
      },
      {
        name: 'XXE Tester',
        description:
          'Finds endpoints that accept XML and checks whether their parser expands DTD entities or loads external entities (file read, SSRF, “billion laughs” denial of service).',
      },
    ],
  },
  {
    label: 'Web Perimeter',
    modules: [
      {
        name: 'Nuclei Scanner',
        description:
          'Runs the open-source nuclei engine’s community templates: thousands of checks for known CVEs, exposed admin panels, default credentials, misconfigurations and leaked files. Destructive and brute-force templates are excluded. Requires nuclei on the scanning server.',
      },
      {
        name: 'CORS Misconfiguration Checker',
        description:
          'Tests the Cross-Origin Resource Sharing policy for overly permissive rules (e.g. reflected or wildcard origins with credentials) that would let a malicious site read a logged-in user’s responses.',
      },
      {
        name: 'SSRF Tester',
        description:
          'Server-Side Request Forgery — tries to make the server fetch internal or cloud-metadata URLs it should never reach, reporting confirmed hits and, separately, weaker signals that need manual review.',
      },
      {
        name: 'HTTP Smuggling Tester',
        description:
          'Probes for request-smuggling signals caused by front-end and back-end servers disagreeing on where one request ends (CL.TE / TE.CL), which can poison other users’ requests.',
      },
      {
        name: 'File Upload Tester',
        description:
          'Tests upload endpoints for missing file-type and content restrictions that would allow a malicious file (e.g. a web shell) to be uploaded and served.',
      },
      {
        name: 'API Data Exposure Tester',
        description:
          'Checks JSON API responses for sensitive fields the client doesn’t need (excessive data exposure), and probes create/update endpoints with an unexpected privileged field (e.g. is_admin, role) to see if the backend accepts and reflects it back (mass assignment).',
      },
    ],
  },
  {
    label: 'Authentication & Sessions',
    modules: [
      {
        name: 'Credential Stuffing Tester',
        description:
          'Replays known breached username/password pairs against the login to detect password reuse and the absence of protections like lockout or MFA.',
      },
      {
        name: 'Dictionary Attack',
        description:
          'Attempts a wordlist of common passwords against a known username to find weak credentials, with human-like pacing to mirror a realistic attacker.',
      },
      {
        name: 'Rainbow Table Attack',
        description:
          'Assesses exposure to precomputed-hash cracking — whether leaked or weakly-hashed credentials could be reversed offline.',
      },
      {
        name: 'Session Security Tester',
        description:
          'Checks session handling for fixation (session ID not rotated after login), token replay after logout, concurrent-session limits, and idle timeout.',
      },
      {
        name: 'JWT Tester',
        description:
          'Tests JSON Web Tokens for weak signing secrets, acceptance of alg=none (unsigned tokens), and kid-header abuse — flaws that let an attacker forge their own tokens.',
      },
      {
        name: 'Weak Randomness Tester',
        description:
          'Collects many independent samples of session cookies and CSRF tokens and checks them for predictability — exact duplicates, sequential counters, timestamp-seeded values, or low observed entropy relative to the sample size.',
      },
    ],
  },
  {
    label: 'Bot & Abuse Defenses',
    modules: [
      {
        name: 'Bot Detection Evaluator',
        description:
          'Measures whether the target detects and blocks automated (bot) traffic, and how easily those defenses are bypassed with evasion techniques.',
      },
      {
        name: 'API Abuse Tester',
        description:
          'Stress-tests endpoints for missing rate limiting and abuse controls — whether the app will keep serving a flood of requests that should have been throttled.',
      },
      {
        name: 'Fairness Under Pressure',
        description:
          'Compares how the app treats legitimate versus attack traffic under load — whether its defenses degrade honest users while letting abuse through.',
      },
      {
        name: 'Distributed Attack Assessor',
        description:
          'Assesses resilience to IP-diversified, distributed request patterns (via Tor or a proxy pool when available, with an honest single-IP fallback otherwise).',
      },
    ],
  },
]

export interface GithubConnectionInfo {
  id: string
  account_login: string
  repository_selection: 'all' | 'selected' | null
  connected_at: string
}

export type NotificationIntegrationType = 'slack' | 'webhook'

export interface NotificationIntegrationEntry {
  id: string
  type: NotificationIntegrationType
  name: string
  url: string
  min_severity: Severity
  active: boolean
  created_at: string
  last_triggered_at: string | null
  last_status: 'success' | 'failed' | null
  last_error: string | null
}

export interface GithubStatus {
  configured: boolean
  connected: boolean
  connection: GithubConnectionInfo | null
  webhook_configured: boolean
}

export interface GithubRepo {
  full_name: string
  private: boolean
  default_branch: string
  updated_at: string | null
  description: string
}

export interface CreditPack {
  id: string
  name: string
  credits: number
  /** Smallest currency unit (cents / paise). */
  amount: number
  currency: string
}

export interface CreditLedgerEntry {
  id: string
  delta: number
  kind: 'trial' | 'purchase' | 'scan' | 'refund' | 'manual' | string
  scan_id: string | null
  note: string | null
  created_at: string | null
}

export interface BillingOverview {
  /** Billing exists only in hosted (SaaS) mode. */
  enabled: boolean
  /** False for the operator's own workspace: its scans are free. */
  metered: boolean
  balance: number
  costs: Record<'DAST' | 'NETWORK' | 'SAST', number>
  packs: CreditPack[]
  payments_configured: boolean
  ledger: CreditLedgerEntry[]
}

export interface CheckoutOrder {
  order_id: string
  key_id: string
  amount: number
  currency: string
  pack: CreditPack
  prefill: { name: string; email: string }
}

export interface CoverageEndpoint {
  method: string
  url: string
  params: string[]
  requests: number
}

export interface ModuleCoverage {
  endpoint_count: number
  param_count: number
  request_count: number
  /** 403/429/503 answers: a firewall or bot protection refusing the scanner. */
  blocked_count?: number
  endpoints: CoverageEndpoint[]
  truncated?: boolean
}

export interface PlatformOverview {
  workspaces: number
  users: number
  signups_30d: number
  scans_30d: number
  running_scans: number
  queued_scans: number
  /** currency -> smallest-unit total */
  revenue: Record<string, number>
  revenue_30d: Record<string, number>
}

export interface PlatformWorkspaceRow {
  id: string
  name: string
  created_at: string | null
  owner_email: string | null
  members: number
  balance: number
  scans: number
  suspended: boolean
  is_operator: boolean
}

export interface PlatformWorkspaceDetail {
  id: string
  name: string
  created_at: string | null
  suspended_at: string | null
  suspended_reason: string | null
  is_operator: boolean
  balance: number
  members: AuthUser[]
  ledger: CreditLedgerEntry[]
  scans: Array<{
    id: string
    type: string | null
    target: string | null
    status: string
    operator: string | null
    credits: number
    error: string | null
    created_at: string | null
    finished_at: string | null
  }>
  payments: Array<{
    id: string
    pack_id: string
    credits: number
    amount: number
    currency: string
    status: string
    created_at: string | null
    paid_at: string | null
  }>
}

export interface PublicPlans {
  enabled: boolean
  currency: string
  trial_credits: number
  costs: Record<'DAST' | 'NETWORK' | 'SAST', number>
  packs: CreditPack[]
}
