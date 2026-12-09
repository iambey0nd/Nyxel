"""
Credits and payments (SaaS mode).

Every scan costs credits (NYXEL_CREDIT_COST_DAST / _NETWORK / _SAST,
default 2 / 1 / 1). A workspace gets NYXEL_TRIAL_CREDITS (default 2, one
web pentest) once its owner verifies their email, and buys more as packs
through Razorpay. The default (operator's) workspace and self-hosted mode
are never charged.

The balance is the sum of the workspace's credit_entries rows. Charging
locks the workspace row first, so two scans started at the same moment
can't both spend the last credits.

Razorpay (raw HTTP, see https://razorpay.com/docs/api/orders/create/):
  NYXEL_RAZORPAY_KEY_ID, NYXEL_RAZORPAY_KEY_SECRET  -- API keys (test or live)
  NYXEL_RAZORPAY_WEBHOOK_SECRET                    -- the webhook's own secret
"""
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import requests
from sqlalchemy import func
from sqlalchemy.orm import Session

from core.mode import is_saas

RAZORPAY_ORDERS_URL = "https://api.razorpay.com/v1/orders"


class BillingError(Exception):
    pass


class InsufficientCredits(BillingError):
    def __init__(self, needed: int, balance: int):
        self.needed = needed
        self.balance = balance
        super().__init__(
            f"Not enough credits: this scan needs {needed} and your workspace has {balance}. "
            f"Buy more on the Billing page.")


# ── Prices ────────────────────────────────────────────────────────────────

def scan_cost(scan_type: str) -> int:
    defaults = {"DAST": 2, "NETWORK": 1, "SAST": 1}
    key = scan_type if scan_type in defaults else "DAST"
    return int(os.getenv(f"NYXEL_CREDIT_COST_{key}", str(defaults[key])))


def trial_credits() -> int:
    return int(os.getenv("NYXEL_TRIAL_CREDITS", "2"))


def currency() -> str:
    return os.getenv("NYXEL_BILLING_CURRENCY", "USD").upper()


@dataclass(frozen=True)
class Pack:
    id: str
    name: str
    credits: int
    amount: int  # smallest currency unit

    def to_public_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "credits": self.credits,
                "amount": self.amount, "currency": currency()}


_DEFAULT_PACKS = [
    {"id": "starter", "name": "Starter", "credits": 10, "amount": 5900},
    {"id": "growth", "name": "Growth", "credits": 25, "amount": 12900},
    {"id": "team", "name": "Team", "credits": 60, "amount": 27900},
]


def packs() -> list:
    """Credit packs on sale. Override with NYXEL_CREDIT_PACKS, a JSON list of
    {"id", "name", "credits", "amount"} (amount in the currency's smallest
    unit, e.g. 5900 = $59.00)."""
    raw = os.getenv("NYXEL_CREDIT_PACKS", "").strip()
    items = _DEFAULT_PACKS
    if raw:
        try:
            items = json.loads(raw)
        except ValueError:
            print("[!] NYXEL_CREDIT_PACKS is not valid JSON; using the default packs.")
    return [Pack(str(p["id"]), str(p["name"]), int(p["credits"]), int(p["amount"])) for p in items]


def find_pack(pack_id: str) -> Optional[Pack]:
    return next((p for p in packs() if p.id == pack_id), None)


# ── Ledger ────────────────────────────────────────────────────────────────

def is_metered(db: Session, workspace_id: str) -> bool:
    """Only customer workspaces in SaaS mode pay for scans."""
    if not is_saas():
        return False
    from core.auth.workspaces import default_workspace_id
    return workspace_id != default_workspace_id(db)


def balance(db: Session, workspace_id: str) -> int:
    from core.auth.models import CreditEntry
    total = db.query(func.coalesce(func.sum(CreditEntry.delta), 0)).filter(
        CreditEntry.workspace_id == workspace_id).scalar()
    return int(total or 0)


def _lock_workspace(db: Session, workspace_id: str) -> None:
    from core.auth.models import Workspace
    db.query(Workspace).filter(Workspace.id == workspace_id).with_for_update().one()


def add_credits(db: Session, workspace_id: str, delta: int, kind: str, *, note: str = None,
                scan_id: str = None, payment_order_id: str = None, created_by_id: str = None):
    from core.auth.models import CreditEntry
    entry = CreditEntry(workspace_id=workspace_id, delta=delta, kind=kind, note=note, scan_id=scan_id,
                        payment_order_id=payment_order_id, created_by_id=created_by_id)
    db.add(entry)
    return entry


def grant_trial_once(db: Session, workspace_id: str) -> bool:
    """Gives the free trial credits, at most once per workspace. Caller commits."""
    from core.auth.models import CreditEntry
    _lock_workspace(db, workspace_id)
    exists = db.query(CreditEntry.id).filter(
        CreditEntry.workspace_id == workspace_id, CreditEntry.kind == "trial").first()
    if exists or trial_credits() <= 0:
        return False
    add_credits(db, workspace_id, trial_credits(), "trial", note="Free trial")
    return True


def charge_scan(db: Session, workspace_id: str, scan_id: str, scan_type: str,
                created_by_id: Optional[str]) -> int:
    """Deducts the scan's cost, or raises InsufficientCredits. Commits.
    Returns the amount charged (0 when the workspace isn't metered)."""
    if not is_metered(db, workspace_id):
        return 0
    cost = scan_cost(scan_type)
    _lock_workspace(db, workspace_id)
    current = balance(db, workspace_id)
    if current < cost:
        db.rollback()
        raise InsufficientCredits(cost, current)
    add_credits(db, workspace_id, -cost, "scan", scan_id=scan_id, created_by_id=created_by_id,
                note=f"{scan_type} scan")
    db.commit()
    return cost


def refund_scan(db: Session, workspace_id: str, scan_id: str, amount: int, reason: str) -> None:
    """Returns a charge for a scan that failed on Nyxel's side. Idempotent."""
    from core.auth.models import CreditEntry
    if amount <= 0:
        return
    _lock_workspace(db, workspace_id)
    already = db.query(CreditEntry.id).filter(
        CreditEntry.scan_id == scan_id, CreditEntry.kind == "refund").first()
    if not already:
        add_credits(db, workspace_id, amount, "refund", scan_id=scan_id, note=reason[:200])
    db.commit()


# ── Razorpay ──────────────────────────────────────────────────────────────

def payments_configured() -> bool:
    return bool(os.getenv("NYXEL_RAZORPAY_KEY_ID") and os.getenv("NYXEL_RAZORPAY_KEY_SECRET"))


def create_razorpay_order(pack: Pack, workspace_id: str, receipt: str) -> dict:
    key_id = os.getenv("NYXEL_RAZORPAY_KEY_ID", "")
    key_secret = os.getenv("NYXEL_RAZORPAY_KEY_SECRET", "")
    try:
        resp = requests.post(
            RAZORPAY_ORDERS_URL,
            auth=(key_id, key_secret),
            json={
                "amount": pack.amount,
                "currency": currency(),
                "receipt": receipt[:40],
                "notes": {"workspace_id": workspace_id, "pack_id": pack.id},
            },
            timeout=15,
        )
    except requests.RequestException as e:
        raise BillingError(f"Could not reach the payment provider ({type(e).__name__}).") from e
    if resp.status_code >= 400:
        # Razorpay's error description is safe to show (no secrets in it).
        try:
            detail = resp.json().get("error", {}).get("description") or resp.reason
        except ValueError:
            detail = resp.reason
        raise BillingError(f"The payment provider refused the order: {detail}")
    return resp.json()


def _hmac_hex(secret: str, message: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_checkout_signature(order_id: str, payment_id: str, signature: str) -> bool:
    """Checkout's signature: HMAC-SHA256 of "<our order id>|<payment id>"
    with the API key secret, hex-encoded."""
    secret = os.getenv("NYXEL_RAZORPAY_KEY_SECRET", "")
    if not (secret and order_id and payment_id and signature):
        return False
    expected = _hmac_hex(secret, f"{order_id}|{payment_id}".encode("utf-8"))
    return hmac.compare_digest(expected, signature)


def verify_webhook_signature(raw_body: bytes, signature: str) -> bool:
    secret = os.getenv("NYXEL_RAZORPAY_WEBHOOK_SECRET", "")
    if not (secret and signature):
        return False
    return hmac.compare_digest(_hmac_hex(secret, raw_body), signature)


def mark_order_paid(db: Session, order_id: str, payment_id: Optional[str],
                    amount: Optional[int] = None, currency_code: Optional[str] = None) -> bool:
    """Grants the order's credits exactly once. Returns True if this call
    granted them. Commits."""
    from core.auth.models import PaymentOrder
    order = db.query(PaymentOrder).filter(PaymentOrder.id == order_id).with_for_update().first()
    if order is None:
        return False
    if order.status == "paid":
        db.commit()
        return False
    # A webhook reports what was actually captured; never grant more than
    # the order was created for.
    if amount is not None and int(amount) < order.amount:
        db.commit()
        return False
    if currency_code is not None and currency_code.upper() != order.currency.upper():
        db.commit()
        return False
    order.status = "paid"
    order.payment_id = payment_id
    order.paid_at = datetime.now(timezone.utc)
    add_credits(db, order.workspace_id, order.credits, "purchase", payment_order_id=order.id,
                created_by_id=order.created_by_id, note=f"{order.pack_id} pack")
    db.commit()
    return True
