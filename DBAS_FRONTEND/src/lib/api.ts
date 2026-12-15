import type {
  AuthUser,
  SetupStatus,
  BillingOverview,
  CheckoutOrder,
  ScanDepth,
  ScanDepthId,
  PlatformOverview,
  PlatformWorkspaceDetail,
  PlatformWorkspaceRow,
  PublicPlans,
  DiscoveredAsset,
  DomainEntry,
  DomainVerificationMethod,
  DomainVerifyResult,
  GithubRepo,
  GithubStatus,
  HistoryEntry,
  InviteEntry,
  KnowledgeEntry,
  LlmStatus,
  PocReport,
  NotificationIntegrationEntry,
  NotificationIntegrationType,
  Role,
  ScanStartRequest,
  ScanStatusResponse,
  Severity,
  SuppressionEntry,
  SuppressionStatus,
  SupplyChainDependency,
  SystemStats,
} from './types'

class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

/** FastAPI sends a string for errors the app raises, but a list of
 * {loc, msg} objects when request validation fails (e.g. an invalid email):
 * turn that into readable text instead of "[object Object]". */
function describeDetail(detail: unknown): string {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map((d) => {
        const field = Array.isArray(d?.loc) ? d.loc[d.loc.length - 1] : ''
        const msg = typeof d?.msg === 'string' ? d.msg.replace(/^Value error, /, '') : 'is invalid'
        return field ? `${String(field).replace(/_/g, ' ')}: ${msg}` : msg
      })
      .join('; ')
  }
  return ''
}

/** multipart upload (no JSON Content-Type, so the browser sets the boundary). */
async function uploadFile<T>(path: string, file: File): Promise<T> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(path, { method: 'POST', body: form, credentials: 'include' })
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = describeDetail(body.detail) || detail
    } catch {
      // not JSON
    }
    throw new ApiError(res.status, detail)
  }
  return res.json()
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers || {})
  headers.set('Content-Type', 'application/json')

  // The auth session lives in an httpOnly cookie (see core/auth/router.py) —
  // without this, the browser won't send it, and every request would look
  // logged-out even right after a successful login.
  const res = await fetch(path, { ...init, headers, credentials: 'include' })
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = describeDetail(body.detail) || detail
    } catch {
      // response wasn't JSON — fall back to statusText
    }
    throw new ApiError(res.status, detail)
  }
  return res.json()
}

export const api = {
  startScan: (req: ScanStartRequest) =>
    apiFetch<{ message: string; scan_id: string; status: string }>('/api/scan/start', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  stopScan: (scanId?: string) =>
    apiFetch<{ message: string }>(`/api/scan/stop${scanId ? `?scan_id=${scanId}` : ''}`, {
      method: 'POST',
    }),

  getStatus: (scanId?: string) =>
    apiFetch<ScanStatusResponse>(`/api/scan/status${scanId ? `?scan_id=${scanId}` : ''}`),

  getLogs: (scanId?: string) =>
    apiFetch<{ logs: string[] }>(`/api/scan/logs${scanId ? `?scan_id=${scanId}` : ''}`),

  getHistory: () => apiFetch<HistoryEntry[]>('/api/scan/history'),

  getHistoryItem: (scanId: string) => apiFetch<HistoryEntry>(`/api/scan/history/${scanId}`),

  getSuppressions: (target: string) =>
    apiFetch<{ target: string; suppressions: SuppressionEntry[] }>(
      `/api/findings/suppressions?target=${encodeURIComponent(target)}`
    ),

  suppressFinding: (req: {
    target: string
    vuln_name: string
    module: string
    severity: string
    status?: SuppressionStatus
    note?: string
  }) =>
    apiFetch<{ message: string; entry: SuppressionEntry }>('/api/findings/suppress', {
      method: 'POST',
      body: JSON.stringify(req),
    }),

  unsuppressFinding: (target: string, fingerprint: string) =>
    apiFetch<{ message: string }>(
      `/api/findings/suppress/${fingerprint}?target=${encodeURIComponent(target)}`,
      { method: 'DELETE' }
    ),

  getSystemStats: () => apiFetch<SystemStats>('/api/system/stats'),

  getLlmStatus: () => apiFetch<LlmStatus>('/api/system/llm-status'),

  getKnowledgeBase: () => apiFetch<{ entries: KnowledgeEntry[] }>('/api/knowledge'),

  getAssets: () => apiFetch<{ assets: DiscoveredAsset[] }>('/api/assets'),

  getSupplyChain: () => apiFetch<{ dependencies: SupplyChainDependency[] }>('/api/supply-chain'),

  // Multipart upload -- can't go through apiFetch, which always sets
  // Content-Type: application/json (the browser needs to set its own
  // multipart boundary for FormData).
  uploadCodebase: (file: File) => uploadFile<{ path: string; filename: string }>('/api/scan/upload-codebase', file),

  uploadApiSpec: (file: File) =>
    uploadFile<{ spec_id: string; filename: string; title: string | null; endpoint_count: number }>(
      '/api/scan/upload-api-spec',
      file,
    ),

  // May 404 if the scan's PoC/HTTP-evidence data isn't in the (in-memory,
  // per-server-session) live state anymore — e.g. after a backend restart.
  // Callers should treat that as "evidence unavailable", not an error to surface.
  getPocReport: (scanId?: string) =>
    apiFetch<PocReport>(`/api/scan/report/poc${scanId ? `?scan_id=${scanId}` : ''}`),

  reportPdfUrl: (file?: string) => `/api/scan/report/latest${file ? `?file=${encodeURIComponent(file)}` : ''}`,
  pocPdfUrl: (file?: string) => `/api/scan/report/poc/pdf${file ? `?file=${encodeURIComponent(file)}` : ''}`,
  remediationPdfUrl: (file?: string) =>
    `/api/scan/report/remediation/pdf${file ? `?file=${encodeURIComponent(file)}` : ''}`,

  getScanHeader: () => apiFetch<{ name: string; value: string }>('/api/workspace/scan-header'),

  rotateScanHeader: () =>
    apiFetch<{ name: string; value: string }>('/api/workspace/scan-header/rotate', { method: 'POST' }),

  getScanDepths: () => apiFetch<Record<ScanDepthId, ScanDepth>>('/api/scan/depths'),
  getLabTargets: () => apiFetch<{ hosts: string[] }>('/api/scan/lab-targets'),

  // ── Platform administration (hosted mode, operators only) ───────────────
  platformOverview: () => apiFetch<PlatformOverview>('/api/platform/overview'),

  platformWorkspaces: (q: string) =>
    apiFetch<PlatformWorkspaceRow[]>(`/api/platform/workspaces${q ? `?q=${encodeURIComponent(q)}` : ''}`),

  platformWorkspace: (id: string) => apiFetch<PlatformWorkspaceDetail>(`/api/platform/workspaces/${encodeURIComponent(id)}`),

  platformAdjustCredits: (id: string, delta: number, note: string) =>
    apiFetch<{ balance: number }>(`/api/platform/workspaces/${encodeURIComponent(id)}/credits`, {
      method: 'POST',
      body: JSON.stringify({ delta, note }),
    }),

  platformSetSuspended: (id: string, suspended: boolean, reason: string) =>
    apiFetch<{ suspended: boolean; scans_stopped: number }>(`/api/platform/workspaces/${encodeURIComponent(id)}/suspend`, {
      method: 'POST',
      body: JSON.stringify({ suspended, reason }),
    }),

  publicPlans: () => apiFetch<PublicPlans>('/api/billing/plans'),

  // ── Billing (hosted mode) ───────────────────────────────────────────────
  getBilling: () => apiFetch<BillingOverview>('/api/billing'),

  createOrder: (packId: string) =>
    apiFetch<CheckoutOrder>('/api/billing/orders', { method: 'POST', body: JSON.stringify({ pack_id: packId }) }),

  verifyPayment: (payment: { razorpay_order_id: string; razorpay_payment_id: string; razorpay_signature: string }) =>
    apiFetch<{ status: string; balance: number }>('/api/billing/verify', {
      method: 'POST',
      body: JSON.stringify(payment),
    }),

  // ── Auth ──────────────────────────────────────────────────────────────
  setupRequired: () => apiFetch<SetupStatus>('/api/auth/setup-required'),

  me: () => apiFetch<AuthUser>('/api/auth/me'),

  login: (email: string, password: string) =>
    apiFetch<AuthUser>('/api/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),

  register: (
    email: string,
    name: string,
    password: string,
    inviteToken?: string,
    setupToken?: string,
    workspaceName?: string,
    acceptTerms?: boolean,
  ) =>
    apiFetch<AuthUser>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email,
        name,
        password,
        invite_token: inviteToken || '',
        setup_token: setupToken || '',
        workspace_name: workspaceName || '',
        accept_terms: !!acceptTerms,
      }),
    }),

  verifyEmail: (token: string) =>
    apiFetch<{ message: string }>('/api/auth/verify-email', { method: 'POST', body: JSON.stringify({ token }) }),

  resendVerification: () => apiFetch<{ message: string }>('/api/auth/resend-verification', { method: 'POST' }),

  forgotPassword: (email: string) =>
    apiFetch<{ message: string }>('/api/auth/forgot-password', { method: 'POST', body: JSON.stringify({ email }) }),

  resetPassword: (token: string, newPassword: string) =>
    apiFetch<{ message: string }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, new_password: newPassword }),
    }),

  logout: () => apiFetch<{ message: string }>('/api/auth/logout', { method: 'POST' }),

  updateProfile: (name: string) =>
    apiFetch<AuthUser>('/api/auth/me', { method: 'PATCH', body: JSON.stringify({ name }) }),

  changePassword: (currentPassword: string, newPassword: string) =>
    apiFetch<{ message: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),

  getInvite: (token: string) => apiFetch<{ email: string; role: Role }>(`/api/auth/invite/${token}`),

  // ── Team management (admin only) ────────────────────────────────────────
  listUsers: () => apiFetch<AuthUser[]>('/api/team/users'),

  listInvites: () => apiFetch<InviteEntry[]>('/api/team/invites'),

  createInvite: (email: string, role: Role) =>
    apiFetch<InviteEntry>('/api/team/invite', { method: 'POST', body: JSON.stringify({ email, role }) }),

  revokeInvite: (inviteId: string) =>
    apiFetch<{ message: string }>(`/api/team/invites/${inviteId}`, { method: 'DELETE' }),

  changeUserRole: (userId: string, role: Role) =>
    apiFetch<AuthUser>(`/api/team/users/${userId}/role`, { method: 'PATCH', body: JSON.stringify({ role }) }),

  deactivateUser: (userId: string) =>
    apiFetch<{ message: string }>(`/api/team/users/${userId}`, { method: 'DELETE' }),

  // ── Domain ownership verification ───────────────────────────────────────
  listDomains: () => apiFetch<DomainEntry[]>('/api/domains'),

  registerDomain: (hostname: string) =>
    apiFetch<DomainEntry>('/api/domains', { method: 'POST', body: JSON.stringify({ hostname }) }),

  verifyDomain: (domainId: string, method: DomainVerificationMethod) =>
    apiFetch<DomainVerifyResult>(`/api/domains/${domainId}/verify`, {
      method: 'POST',
      body: JSON.stringify({ method }),
    }),

  deleteDomain: (domainId: string) =>
    apiFetch<{ message: string }>(`/api/domains/${domainId}`, { method: 'DELETE' }),

  // ── GitHub integration ───────────────────────────────────────────────────
  getGithubStatus: () => apiFetch<GithubStatus>('/api/integrations/github/status'),

  // ── Notification integrations (Slack / generic webhook) ──────────────────
  listNotificationIntegrations: () => apiFetch<NotificationIntegrationEntry[]>('/api/integrations/notifications'),

  createNotificationIntegration: (type: NotificationIntegrationType, name: string, url: string, minSeverity: Severity) =>
    apiFetch<NotificationIntegrationEntry>('/api/integrations/notifications', {
      method: 'POST',
      body: JSON.stringify({ type, name, url, min_severity: minSeverity }),
    }),

  updateNotificationIntegration: (id: string, patch: { name?: string; min_severity?: Severity; active?: boolean }) =>
    apiFetch<NotificationIntegrationEntry>(`/api/integrations/notifications/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  deleteNotificationIntegration: (id: string) =>
    apiFetch<{ message: string }>(`/api/integrations/notifications/${id}`, { method: 'DELETE' }),

  testNotificationIntegration: (id: string) =>
    apiFetch<{ message: string }>(`/api/integrations/notifications/${id}/test`, { method: 'POST' }),

  getGithubInstallUrl: () => apiFetch<{ install_url: string }>('/api/integrations/github/install-url'),

  disconnectGithub: () => apiFetch<{ message: string }>('/api/integrations/github', { method: 'DELETE' }),

  listGithubRepos: () => apiFetch<GithubRepo[]>('/api/integrations/github/repos'),

  importGithubRepo: (fullName: string, branch: string) =>
    apiFetch<{ path: string; filename: string }>('/api/scan/import-github-repo', {
      method: 'POST',
      body: JSON.stringify({ full_name: fullName, branch }),
    }),
}

export { ApiError }
