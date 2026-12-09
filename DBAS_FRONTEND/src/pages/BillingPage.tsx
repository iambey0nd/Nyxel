import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Coins } from 'lucide-react'
import { AppShell } from '../components/layout/AppShell'
import { Card, CardBody, CardHeader } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { EmptyState, Spinner } from '../components/ui/Misc'
import { api, ApiError } from '../lib/api'
import { useAuth } from '../lib/auth'
import type { CheckoutOrder, CreditPack } from '../lib/types'

const SCAN_LABELS = { DAST: 'Web app pentest', NETWORK: 'Network scan', SAST: 'Code review' } as const

const KIND_LABELS: Record<string, string> = {
  trial: 'Free trial',
  purchase: 'Purchase',
  scan: 'Scan',
  refund: 'Refund',
  manual: 'Adjustment',
}

export function formatMoney(amount: number, currency: string) {
  try {
    return new Intl.NumberFormat(undefined, { style: 'currency', currency }).format(amount / 100)
  } catch {
    return `${(amount / 100).toFixed(2)} ${currency}`
  }
}

interface RazorpayResponse {
  razorpay_payment_id: string
  razorpay_order_id: string
  razorpay_signature: string
}

declare global {
  interface Window {
    Razorpay?: new (options: Record<string, unknown>) => { open: () => void; on: (e: string, cb: (r: unknown) => void) => void }
  }
}

/** Razorpay's Checkout script, loaded only when someone buys. */
function loadCheckout(): Promise<void> {
  if (window.Razorpay) return Promise.resolve()
  return new Promise((resolve, reject) => {
    const script = document.createElement('script')
    script.src = 'https://checkout.razorpay.com/v1/checkout.js'
    script.onload = () => resolve()
    script.onerror = () => reject(new Error('Could not load the payment window. Check your connection and try again.'))
    document.body.appendChild(script)
  })
}

function openCheckout(order: CheckoutOrder): Promise<RazorpayResponse> {
  return new Promise((resolve, reject) => {
    const rzp = new window.Razorpay!({
      key: order.key_id,
      amount: order.amount,
      currency: order.currency,
      order_id: order.order_id,
      name: 'Nyxel',
      description: `${order.pack.name}: ${order.pack.credits} credits`,
      prefill: order.prefill,
      theme: { color: '#7c3aed' },
      handler: (response: RazorpayResponse) => resolve(response),
      modal: { ondismiss: () => reject(new Error('dismissed')) },
    })
    rzp.on('payment.failed', (r: unknown) => {
      const desc = (r as { error?: { description?: string } })?.error?.description
      reject(new Error(desc || 'The payment failed.'))
    })
    rzp.open()
  })
}

export function BillingPage() {
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const { data, isLoading } = useQuery({ queryKey: ['billing'], queryFn: api.getBilling })
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const [buying, setBuying] = useState<string | null>(null)

  const buy = useMutation({
    mutationFn: async (pack: CreditPack) => {
      setBuying(pack.id)
      await loadCheckout()
      const order = await api.createOrder(pack.id)
      const payment = await openCheckout(order)
      return api.verifyPayment(payment)
    },
    onSuccess: (res, pack) => {
      setMessage({ ok: true, text: `Payment received: ${pack.credits} credits added. Balance: ${res.balance}.` })
      queryClient.invalidateQueries({ queryKey: ['billing'] })
    },
    onError: (err) => {
      if (err instanceof Error && err.message === 'dismissed') return setMessage(null)
      setMessage({ ok: false, text: err instanceof ApiError || err instanceof Error ? err.message : 'Payment failed.' })
      // A webhook may still confirm a payment the browser lost track of.
      queryClient.invalidateQueries({ queryKey: ['billing'] })
    },
    onSettled: () => setBuying(null),
  })

  if (isLoading || !data) {
    return (
      <AppShell title="Billing">
        <div className="flex justify-center py-16">
          <Spinner />
        </div>
      </AppShell>
    )
  }

  if (!data.enabled) {
    return (
      <AppShell title="Billing">
        <EmptyState title="No billing on this server" description="Self-hosted Nyxel doesn't meter scans." />
      </AppShell>
    )
  }

  const isAdmin = user?.role === 'admin'

  return (
    <AppShell title="Billing" subtitle="Scan credits for your workspace">
      <div className="space-y-4 pb-10">
        <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <Card>
            <CardBody className="space-y-2 py-5">
              <p className="text-xs font-medium uppercase tracking-wide text-text-muted">Balance</p>
              <p className="flex items-center gap-2 text-3xl font-bold text-text">
                <Coins className="size-6 text-accent" />
                {data.metered ? data.balance : '∞'}
                <span className="text-sm font-normal text-text-muted">credits</span>
              </p>
              {!data.metered && <p className="text-xs text-text-muted">Scans in this workspace are not charged.</p>}
            </CardBody>
          </Card>
          <Card>
            <CardBody className="space-y-2 py-5">
              <p className="text-xs font-medium uppercase tracking-wide text-text-muted">What a scan costs</p>
              <div className="flex flex-wrap gap-x-6 gap-y-2">
                {(Object.keys(SCAN_LABELS) as (keyof typeof SCAN_LABELS)[]).map((k) => (
                  <p key={k} className="text-sm text-text-secondary">
                    {SCAN_LABELS[k]}: <strong className="text-text">{data.costs[k]}</strong> credit{data.costs[k] === 1 ? '' : 's'}
                  </p>
                ))}
              </div>
              <p className="text-xs text-text-muted">Credits never expire. A scan that fails on our side is refunded automatically.</p>
            </CardBody>
          </Card>
        </div>

        {message && (
          <p
            className={
              message.ok
                ? 'flex items-center gap-2 rounded-md bg-success-soft px-3 py-2 text-sm text-success'
                : 'rounded-md bg-critical-soft px-3 py-2 text-sm text-critical'
            }
          >
            {message.ok && <CheckCircle2 className="size-4" />}
            {message.text}
          </p>
        )}

        <Card>
          <CardHeader title="Buy credits" subtitle={isAdmin ? undefined : 'Only workspace admins can buy credits.'} />
          <CardBody>
            {!data.payments_configured && (
              <p className="mb-3 text-xs text-text-muted">Payments aren't set up on this server yet.</p>
            )}
            <div className="grid gap-3 sm:grid-cols-3">
              {data.packs.map((pack) => (
                <div key={pack.id} className="flex flex-col gap-3 rounded-lg border border-border p-4">
                  <div>
                    <p className="text-sm font-semibold text-text">{pack.name}</p>
                    <p className="text-2xl font-bold text-text">{formatMoney(pack.amount, pack.currency)}</p>
                  </div>
                  <p className="text-sm text-text-secondary">
                    {pack.credits} credits
                    <span className="block text-xs text-text-muted">
                      {Math.floor(pack.credits / Math.max(1, data.costs.DAST))} web app pentests, or{' '}
                      {Math.floor(pack.credits / Math.max(1, data.costs.SAST))} code reviews
                    </span>
                  </p>
                  <Button
                    className="mt-auto"
                    disabled={!isAdmin || !data.payments_configured || buy.isPending}
                    loading={buying === pack.id}
                    onClick={() => {
                      setMessage(null)
                      buy.mutate(pack)
                    }}
                  >
                    Buy
                  </Button>
                </div>
              ))}
            </div>
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="History" subtitle="Last 100 changes" />
          <CardBody>
            {data.ledger.length === 0 ? (
              <p className="text-sm text-text-muted">No credit activity yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-text-muted">
                      <th className="pb-2 font-medium">Date</th>
                      <th className="pb-2 font-medium">Type</th>
                      <th className="pb-2 font-medium">Details</th>
                      <th className="pb-2 text-right font-medium">Credits</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ledger.map((e) => (
                      <tr key={e.id} className="border-t border-border">
                        <td className="py-2 pr-3 whitespace-nowrap text-text-secondary">
                          {e.created_at ? new Date(e.created_at).toLocaleString() : ''}
                        </td>
                        <td className="py-2 pr-3">
                          <Badge tone={e.delta > 0 ? 'success' : 'muted'}>{KIND_LABELS[e.kind] ?? e.kind}</Badge>
                        </td>
                        <td className="py-2 pr-3 text-text-secondary">{e.note}</td>
                        <td className={`py-2 text-right font-medium ${e.delta > 0 ? 'text-success' : 'text-text'}`}>
                          {e.delta > 0 ? `+${e.delta}` : e.delta}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </CardBody>
        </Card>
      </div>
    </AppShell>
  )
}
