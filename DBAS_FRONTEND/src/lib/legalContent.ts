/**
 * Legal pages for the hosted service. DRAFTS: replace every [bracketed]
 * placeholder and have a lawyer review them before launch, then set
 * LEGAL_DRAFT to false to remove the banner.
 */

export const LEGAL_DRAFT = true

export const LEGAL_ENTITY = '[Company legal name]'
export const LEGAL_CONTACT = '[legal@your-domain.com]'
export const LEGAL_JURISDICTION = '[governing law and courts, e.g. the laws of India, courts of Mumbai]'
export const LEGAL_UPDATED = '[Effective date]'

export interface LegalSection {
  heading: string
  paragraphs?: string[]
  bullets?: string[]
}

export interface LegalDoc {
  slug: string
  title: string
  intro: string
  sections: LegalSection[]
}

const terms: LegalDoc = {
  slug: 'terms',
  title: 'Terms of Service',
  intro: `These terms govern your use of Nyxel, a security testing service operated by ${LEGAL_ENTITY} ("we", "us"). By creating an account or using the service you agree to them, on your own behalf and on behalf of the organization you represent.`,
  sections: [
    {
      heading: '1. The service',
      paragraphs: [
        'Nyxel runs automated security tests (dynamic web application testing, network scanning and source code review) against targets you choose, and produces reports of what it finds.',
        'Automated testing finds many issues but not all of them. A report with no findings does not mean a system is secure, and Nyxel is not a substitute for a manual penetration test where one is required.',
      ],
    },
    {
      heading: '2. Your account',
      bullets: [
        'You must give accurate information, keep your password secure, and tell us promptly about any unauthorized use of your account.',
        'You are responsible for everything done through your workspace, including by teammates you invite.',
        'You must be at least 18 and able to enter into a binding contract.',
      ],
    },
    {
      heading: '3. Authorization to test',
      paragraphs: [
        'You may only test systems you own, or systems whose owner has given you written authorization to test. You must follow our Acceptable Use Policy, which forms part of these terms.',
        'Proving control of a domain through Nyxel’s verification does not by itself mean you are authorized to test everything served from it (for example, third-party services hosted on your domain). You remain responsible for having authorization.',
        'You will indemnify us against claims arising from tests you run without proper authorization.',
      ],
    },
    {
      heading: '4. Credits and payment',
      bullets: [
        'Scans are paid for with credits. The credits each scan type costs are shown in the app before you start a scan.',
        'Credit packs are paid in advance through our payment provider. Prices include or exclude taxes as shown at checkout.',
        'Credits do not expire and have no cash value. Refunds are covered by our Refund Policy.',
        'A scan that fails because of a fault on our side is refunded in credits automatically.',
      ],
    },
    {
      heading: '5. Your data',
      paragraphs: [
        'You keep all rights to the targets, code and data you submit. You give us the rights we need to run the service: storing uploads, sending test traffic, and generating and storing reports. How we handle personal data is described in our Privacy Policy.',
        'Reports can contain sensitive information about your systems. Keep exported reports secure.',
      ],
    },
    {
      heading: '6. Suspension and termination',
      paragraphs: [
        'We may suspend or terminate access, without refund, if you breach these terms or the Acceptable Use Policy, if we receive a credible complaint that you tested a system without authorization, or if required by law.',
        `You can stop using the service at any time and ask us to delete your workspace by writing to ${LEGAL_CONTACT}.`,
      ],
    },
    {
      heading: '7. Disclaimers and liability',
      paragraphs: [
        'The service is provided "as is". To the extent the law allows, we disclaim all implied warranties, including fitness for a particular purpose.',
        'Security testing sends unusual traffic to the systems tested and can, in rare cases, affect their availability or data. You accept this risk for targets you choose to test, and you should test staging environments where you can.',
        'To the extent the law allows, our total liability for any claim relating to the service is limited to the amount you paid us in the 12 months before the claim, and we are not liable for indirect or consequential losses.',
      ],
    },
    {
      heading: '8. Changes',
      paragraphs: [
        'We may update these terms. If a change is material we will notify you by email or in the app before it takes effect. Continuing to use the service after that means you accept the updated terms.',
      ],
    },
    {
      heading: '9. Governing law and contact',
      paragraphs: [
        `These terms are governed by ${LEGAL_JURISDICTION}.`,
        `Questions: ${LEGAL_CONTACT}.`,
      ],
    },
  ],
}

const acceptableUse: LegalDoc = {
  slug: 'acceptable-use',
  title: 'Acceptable Use Policy',
  intro:
    'Nyxel sends real attack traffic. This policy sets out what you may and may not point it at. Breaking it can lead to immediate suspension, and we cooperate with owners of systems tested without permission.',
  sections: [
    {
      heading: 'You may',
      bullets: [
        'Test domains, applications, networks and code that you or your organization own.',
        'Test systems belonging to someone else when you hold their written authorization covering the scope and timing of the test, such as a signed engagement letter or a bug bounty program whose rules allow automated testing.',
      ],
    },
    {
      heading: 'You must not',
      bullets: [
        'Test any system you are not authorized to test, or exceed the scope of your authorization.',
        'Use the service to deny or degrade anyone’s service, including by deliberately overloading a target.',
        'Use findings to access, change or extract data beyond what is needed to demonstrate a vulnerability to the system’s owner.',
        'Test critical infrastructure, healthcare, government or financial systems without explicit written approval from the operator of that system.',
        'Attempt to attack, probe or bypass the security of Nyxel itself, other customers’ workspaces, or our infrastructure.',
        'Resell or share access to the service, or use it to build a competing product.',
        'Upload code or data you have no right to share.',
      ],
    },
    {
      heading: 'Verification and records',
      paragraphs: [
        'In the hosted service, web and network targets must be domains your workspace has verified. We keep a record of who started each scan, against what, and when, and we may share it with the owner of a tested system or with authorities if we receive a credible complaint.',
      ],
    },
    {
      heading: 'Reporting abuse',
      paragraphs: [
        `If you believe Nyxel was used to test your systems without permission, write to ${LEGAL_CONTACT} with the time, your IP addresses or domains, and any logs. We investigate every report.`,
      ],
    },
  ],
}

const privacy: LegalDoc = {
  slug: 'privacy',
  title: 'Privacy Policy',
  intro: `This policy explains what personal data ${LEGAL_ENTITY} collects when you use Nyxel, why, and your rights over it. We act as data controller for account data and as processor for data in the systems you test.`,
  sections: [
    {
      heading: 'What we collect',
      bullets: [
        'Account data: name, email address, password (stored only as a one-way hash), workspace name, role, and when you accepted our terms.',
        'Billing data: what you bought and when. Card and payment details are handled by our payment provider (Razorpay) and never reach our servers.',
        'Usage data: scans you start, their targets and results, domains you verify, integrations you connect, and security logs such as sign-in attempts and IP addresses.',
        'Data from tested systems: responses captured as evidence of a finding can contain personal data held by those systems. We process it only to produce your report.',
      ],
    },
    {
      heading: 'Why we use it',
      bullets: [
        'To provide the service you signed up for (contract).',
        'To bill you and keep financial records (legal obligation).',
        'To keep the service secure, prevent abuse and investigate complaints about unauthorized testing (legitimate interests).',
        'To send essential emails such as verification, password resets and invites. We do not send marketing without your consent.',
      ],
    },
    {
      heading: 'Who we share it with',
      bullets: [
        '[Hosting provider, name and region]',
        '[Email delivery provider]',
        'Razorpay, for payments',
        'Optional AI review of findings, only when you enable it for a scan: the finding’s evidence is sent to the AI provider configured by us [name the provider].',
        'Authorities or the owners of tested systems, where the law requires it or to investigate abuse.',
      ],
    },
    {
      heading: 'How long we keep it',
      bullets: [
        'Account and workspace data: while your account exists, then deleted within [30] days of closure.',
        'Uploaded code: [30] days, then deleted automatically.',
        'Scan reports: while your workspace exists, unless you delete them sooner.',
        'Billing records: as long as tax law requires.',
      ],
    },
    {
      heading: 'Your rights',
      paragraphs: [
        `You can ask to access, correct, export or delete your personal data, or withdraw consent, by writing to ${LEGAL_CONTACT}. Depending on where you live (for example under India’s Digital Personal Data Protection Act or the EU GDPR) you may also complain to your data protection authority.`,
      ],
    },
    {
      heading: 'Security',
      paragraphs: [
        'Data is encrypted in transit. Secrets you give us, such as webhook URLs and queued scan credentials, are encrypted at rest. Access is limited to staff who need it.',
      ],
    },
  ],
}

const refunds: LegalDoc = {
  slug: 'refunds',
  title: 'Refund Policy',
  intro: 'Credits are bought in advance and used per scan. This is how refunds work.',
  sections: [
    {
      heading: 'Automatic credit refunds',
      bullets: [
        'A scan that fails because of an error on our side is refunded in credits automatically.',
        'A scan interrupted by our maintenance or a server restart is refunded in credits automatically.',
        'A queued scan you cancel before it starts is refunded in credits.',
        'A scan you stop after it has started is not refunded, because the testing has already been done.',
      ],
    },
    {
      heading: 'Money refunds',
      bullets: [
        `Unused credits from a pack bought in the last [14] days can be refunded to the original payment method. Write to ${LEGAL_CONTACT} with your workspace name.`,
        'Credits that have been used, and free trial credits, cannot be refunded.',
        'Accounts suspended for breaking the Acceptable Use Policy are not eligible for refunds.',
        'Approved refunds are processed within [5–7] business days. When your bank receives them depends on the bank.',
      ],
    },
  ],
}

export const LEGAL_DOCS: Record<string, LegalDoc> = {
  terms,
  'acceptable-use': acceptableUse,
  privacy,
  refunds,
}
