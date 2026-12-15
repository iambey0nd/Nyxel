import { Zap, FileCheck, GitBranch, ScanSearch, FileSearch, Users, type LucideIcon } from 'lucide-react'

export const FEATURES: { icon: LucideIcon; title: string; description: string }[] = [
  {
    icon: ScanSearch,
    title: 'Full-Spectrum DAST',
    description: '19 live attack modules — SQLi, XSS, IDOR, SSRF, JWT abuse, smuggling, and more — run against your real running app.',
  },
  {
    icon: FileSearch,
    title: 'Code Review (SAST)',
    description: 'Upload a codebase and run Semgrep-backed static analysis plus dependency (SCA) scanning — no live environment needed.',
  },
  {
    icon: GitBranch,
    title: 'Exploit Chaining',
    description: 'Individual findings are automatically linked into realistic multi-step attack paths, not just a flat list of CVEs.',
  },
  {
    icon: Zap,
    title: 'PoC & Remediation, Included',
    description: 'Every confirmed vulnerability ships with a reproducible PoC script and concrete, CWE-specific remediation steps.',
  },
  {
    icon: FileCheck,
    title: 'Compliance-Mapped',
    description: 'Every finding crosswalks to five major frameworks out of the box — see the Compliance page.',
  },
  {
    icon: Users,
    title: 'Team & Role Access',
    description: 'Invite your team with admin, analyst, or viewer roles — every account backed by a real login, not a shared API key.',
  },
]

export const COMPLIANCE_FRAMEWORKS = [
  {
    name: 'OWASP Top 10',
    detail: '2021 edition',
    description: 'The baseline every web app is expected to defend against — injection, broken access control, misconfiguration, and the rest of the ten categories.',
  },
  {
    name: 'PCI-DSS',
    detail: 'v4.0',
    description: 'Required for anything that touches cardholder data. Findings map to the specific numbered requirement they violate.',
  },
  {
    name: 'SOC 2',
    detail: 'Trust Services Criteria',
    description: 'What auditors ask for in a SOC 2 Type II review — findings map to the relevant Trust Services Criteria control.',
  },
  {
    name: 'ISO/IEC 27001',
    detail: '2022, Annex A',
    description: 'International standard for information security management — findings map to the relevant Annex A control.',
  },
  {
    name: 'NIST SP 800-53',
    detail: 'Rev 5',
    description: 'The control catalog behind FedRAMP and most US federal security requirements.',
  },
]

export type PlanCta = { label: string; kind: 'app' | 'mailto' }
export const SALES_EMAIL = 'sales@nyxel.security'
