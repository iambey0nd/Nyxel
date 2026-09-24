import { ExternalLink, KeyRound } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { CodeBlock } from '../components/ui/CodeBlock'

const BASE_URL = window.location.origin

export function DevelopersPage() {
  return (
    <AppShell title="API" subtitle="Automate scans and pull results from your own tooling">
      <div className="max-w-2xl space-y-5 pb-10">
        <Card>
          <CardHeader title="Authentication" action={<KeyRound className="size-4 text-text-muted" />} />
          <CardBody className="space-y-3">
            <p className="text-sm text-text-secondary">
              Every request needs an <code className="font-mono text-xs text-accent-text">X-API-Key</code> header
              matching the <code className="font-mono text-xs text-accent-text">DBAS_API_KEY</code> configured on the
              backend. Browser sessions (this dashboard) authenticate with a cookie instead — no key needed here.
            </p>
            <CodeBlock label="bash" code={`curl -H "X-API-Key: $DBAS_API_KEY" \\\n  ${BASE_URL}/api/scan/history`} />
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Start a Scan" />
          <CardBody className="space-y-3">
            <CodeBlock
              label="bash"
              code={`curl -X POST ${BASE_URL}/api/scan/start \\\n  -H "X-API-Key: $DBAS_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{\n    "target": "https://staging.example.com",\n    "confirm_authorized": "own staging infra",\n    "modules": ["Automated Reconnaissance", "SQL Injection Scanner"]\n  }'`}
            />
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Full Reference" />
          <CardBody>
            <p className="mb-3 text-sm text-text-secondary">
              Every endpoint — scan lifecycle, reports, PoC export, team management — is documented with
              interactive request/response schemas.
            </p>
            <Button
              variant="secondary"
              size="sm"
              icon={<ExternalLink className="size-3.5" />}
              onClick={() => window.open('/docs', '_blank')}
            >
              Open API Docs
            </Button>
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}
