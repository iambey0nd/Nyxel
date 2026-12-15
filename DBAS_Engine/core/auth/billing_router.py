"""
Billing API: credit balance, packs, purchases (Razorpay), and the webhook
that confirms payments server-to-server. See core/billing.py.
"""
import json
import os
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .db import get_db
from .dependencies import get_current_user, require_role
from .models import CreditEntry, PaymentOrder, User
from .. import billing
from ..mode import is_saas
from ..rate_limit import limiter

router = APIRouter()


class CreateOrderRequest(BaseModel):
    pack_id: str


class VerifyPaymentRequest(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str


@router.get("/api/billing/plans")
def public_plans():
    """Public (no sign-in) pricing for the marketing Pricing page."""
    return {
        "enabled": is_saas(),
        "currency": billing.currency(),
        "trial_credits": billing.trial_credits(),
        "costs": {t: billing.scan_cost(t) for t in ("DAST", "NETWORK", "SAST")},
        "packs": [p.to_public_dict() for p in billing.packs()],
    }


@router.get("/api/billing")
def billing_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    metered = billing.is_metered(db, user.workspace_id)
    entries = (db.query(CreditEntry).filter(CreditEntry.workspace_id == user.workspace_id)
               .order_by(CreditEntry.created_at.desc()).limit(100).all())
    return {
        "enabled": is_saas(),
        "metered": metered,
        "balance": billing.balance(db, user.workspace_id),
        "costs": {t: billing.scan_cost(t) for t in ("DAST", "NETWORK", "SAST")},
        "packs": [p.to_public_dict() for p in billing.packs()],
        "payments_configured": billing.payments_configured(),
        "ledger": [e.to_public_dict() for e in entries],
    }


@router.post("/api/billing/orders")
@limiter.limit("10/minute")
def create_order(request: Request, req: CreateOrderRequest,
                 user: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    """Starts a purchase: creates the Razorpay order and returns what the
    browser's Checkout needs. Credits are granted only after the payment is
    confirmed (verify below, or the webhook)."""
    if not is_saas():
        raise HTTPException(status_code=404, detail="Billing is only available in hosted mode.")
    if not billing.payments_configured():
        raise HTTPException(status_code=503, detail="Payments aren't set up on this server yet.")
    pack = billing.find_pack(req.pack_id)
    if pack is None:
        raise HTTPException(status_code=400, detail="Unknown credit pack.")
    receipt = f"nyx_{secrets.token_hex(8)}"
    try:
        rp_order = billing.create_razorpay_order(pack, user.workspace_id, receipt)
    except billing.BillingError as e:
        raise HTTPException(status_code=502, detail=str(e))
    db.add(PaymentOrder(
        id=rp_order["id"], workspace_id=user.workspace_id, created_by_id=user.id, pack_id=pack.id,
        credits=pack.credits, amount=pack.amount, currency=billing.currency(),
    ))
    db.commit()
    return {
        "order_id": rp_order["id"],
        "key_id": os.getenv("NYXEL_RAZORPAY_KEY_ID", ""),
        "amount": pack.amount,
        "currency": billing.currency(),
        "pack": pack.to_public_dict(),
        "prefill": {"name": user.name, "email": user.email},
    }


@router.post("/api/billing/verify")
@limiter.limit("20/minute")
def verify_payment(request: Request, req: VerifyPaymentRequest,
                   user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Called by the browser after Checkout succeeds. The signature is
    computed over OUR stored order id, so a forged or swapped order id
    fails."""
    order = db.query(PaymentOrder).filter(
        PaymentOrder.id == req.razorpay_order_id, PaymentOrder.workspace_id == user.workspace_id).first()
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found.")
    if not billing.verify_checkout_signature(order.id, req.razorpay_payment_id, req.razorpay_signature):
        raise HTTPException(status_code=400, detail="Payment could not be verified.")
    billing.mark_order_paid(db, order.id, req.razorpay_payment_id)
    return {"status": "paid", "balance": billing.balance(db, user.workspace_id)}


@router.post("/api/billing/razorpay-webhook")
async def razorpay_webhook(request: Request, db: Session = Depends(get_db)):
    """Razorpay's server-to-server confirmation, so credits arrive even if
    the customer closes the tab before the browser confirms. Subscribe the
    webhook to payment.captured and order.paid."""
    raw = await request.body()
    if not billing.verify_webhook_signature(raw, request.headers.get("X-Razorpay-Signature", "")):
        raise HTTPException(status_code=400, detail="Invalid signature.")
    try:
        event = json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="Malformed payload.")

    payload = event.get("payload") or {}
    payment = (payload.get("payment") or {}).get("entity") or {}
    order = (payload.get("order") or {}).get("entity") or {}
    name = event.get("event")
    if name in ("payment.captured", "order.paid"):
        order_id = payment.get("order_id") or order.get("id")
        if order_id:
            billing.mark_order_paid(
                db, order_id, payment.get("id"),
                amount=payment.get("amount") if payment else order.get("amount_paid"),
                currency_code=payment.get("currency") or order.get("currency"),
            )
    # Everything else (and repeats) is acknowledged, so Razorpay stops retrying.
    return {"ok": True}
