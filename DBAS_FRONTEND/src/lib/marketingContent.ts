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
export type Currency = 'USD' | 'INR'

export const CURRENCIES: { code: Currency; label: string }[] = [
  { code: 'USD', label: '$ USD' },
  { code: 'INR', label: '₹ INR' },
]

export const PLANS: {
  name: string
  price: Record<Currency, string>
  period?: string
  description: string
  features: string[]
  cta: PlanCta
  highlighted?: boolean
}[] = [
  {
    name: 'Starter',
    price: { USD: '$49', INR: '₹4,199' },
    period: '/month',
    description: 'For a solo developer or small team securing one app.',
    features: ['Up to 5 pentests / month', 'Full DAST module suite', '1 seat', 'PDF audit reports'],
    cta: { label: 'Start free trial', kind: 'app' },
  },
  {
    name: 'Team',
    price: { USD: '$249', INR: '₹20,999' },
    period: '/month',
    description: 'For a security or engineering team running assessments regularly.',
    features: [
      'Unlimited pentests',
      'DAST + Code Review (SAST/SCA)',
      'Up to 10 seats with roles',
      'Compliance mapping, all 5 frameworks',
      'PoC scripts + remediation exports',
    ],
    cta: { label: 'Start free trial', kind: 'app' },
    highlighted: true,
  },
  {
    name: 'Enterprise',
    price: { USD: 'Custom', INR: 'Custom' },
    description: 'For organizations that need it self-hosted, on their own infrastructure.',
    features: ['Everything in Team', 'Self-hosted deployment — your data never leaves your infra', 'Unlimited seats', 'Dedicated support & SLA'],
    cta: { label: 'Contact sales', kind: 'mailto' },
  },
]

// Replace with a real inbox before this goes in front of customers.
export const SALES_EMAIL = 'sales@nyxel.security'
