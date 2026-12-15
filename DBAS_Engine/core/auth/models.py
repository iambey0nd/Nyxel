"""
SQLAlchemy models for Nyxel's user/team accounts.

Roles (matching the original product spec's "Team Management" page):
  admin   — full access: run scans, manage authorization records, invite/
            remove users, change roles.
  analyst — run scans, view/manage findings and reports. Cannot manage team.
  viewer  — read-only: view scans, reports, findings. Cannot start/stop
            scans or touch team management.
"""
import uuid
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey, Integer, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship
from sqlalchemy.types import TypeDecorator

from .db import Base
from .crypto import encrypt_secret, decrypt_secret


class EncryptedString(TypeDecorator):
    """A String column that's encrypted at rest (see crypto.py) and
    transparently decrypted back to plaintext in Python -- every existing
    call site that reads/writes this column keeps working unchanged."""
    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return encrypt_secret(value)

    def process_result_value(self, value, dialect):
        return decrypt_secret(value)

ROLES = ("admin", "analyst", "viewer")
INVITE_EXPIRY_DAYS = 7


def _uuid() -> str:
    return uuid.uuid4().hex


class Workspace(Base):
    """A customer's tenant: its members, scans, domains, integrations and
    (later) credits. In self-hosted mode there is exactly one, created for
    the existing team on first start; in SaaS mode every sign-up creates
    one. Every row that belongs to a customer carries workspace_id, and
    every read filters on it."""
    __tablename__ = "workspaces"

    id = Column(String, primary_key=True, default=_uuid)
    name = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    # Set by a platform admin; members can't sign in or scan while set.
    suspended_at = Column(DateTime(timezone=True), nullable=True)
    suspended_reason = Column(String, nullable=True)
    # Value of the X-Nyxel-Scan header this workspace's scans send to their
    # own targets, so a CDN/WAF rule can let them past bot protection.
    scan_header_secret = Column(EncryptedString, nullable=True)

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=_uuid)
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=True, index=True)
    workspace = relationship("Workspace")
    email = Column(String, unique=True, nullable=False, index=True)
    name = Column(String, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    # Session tokens issued before this moment are rejected -- set on
    # password change so a stolen session can't outlive the password reset.
    sessions_valid_after = Column(DateTime(timezone=True), nullable=True)
    # None until the user clicks the emailed link. SaaS mode requires it
    # before scanning; accounts that existed before this column are marked
    # verified by init_db.
    email_verified_at = Column(DateTime(timezone=True), nullable=True)
    # When the user accepted the Terms of Service and Acceptable Use Policy
    # (required for public sign-up in SaaS mode).
    terms_accepted_at = Column(DateTime(timezone=True), nullable=True)

    def to_public_dict(self) -> dict:
        """Never include hashed_password — this is what any API response
        that touches a User should serialize, full stop."""
        return {
            "id": self.id,
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "is_active": self.is_active,
            "email_verified": self.email_verified_at is not None,
            "workspace": self.workspace.to_public_dict() if self.workspace else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class EmailToken(Base):
    """One-time link tokens for email verification and password reset.
    Only a SHA-256 of the token is stored, so a database leak can't be
    turned into account takeovers."""
    __tablename__ = "email_tokens"

    id = Column(String, primary_key=True, default=_uuid)
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    purpose = Column(String, nullable=False)  # "verify_email" | "reset_password"
    token_hash = Column(String, unique=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)


class ScanRecord(Base):
    """Which workspace a finished scan belongs to, plus its history entry.

    report_manager.py still writes reports/history_db.json (the CLI depends
    on it); the server copies each finished dashboard scan's entry here
    with its owner, and every history/report/asset endpoint reads from
    this table filtered by workspace instead of from the shared file."""
    __tablename__ = "scan_records"

    scan_id = Column(String, primary_key=True)
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=False, index=True)
    created_by_id = Column(String, ForeignKey("users.id"), nullable=True)
    scan_type = Column(String, nullable=True)  # DAST | NETWORK | SAST
    target = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    entry = Column(JSONB, nullable=False)


class RevokedToken(Base):
    """Session tokens explicitly logged out before their natural expiry.
    Rows past expires_at are dead weight and can be pruned at any time."""
    __tablename__ = "revoked_tokens"

    jti = Column(String, primary_key=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class Invite(Base):
    __tablename__ = "invites"

    id = Column(String, primary_key=True, default=_uuid)
    email = Column(String, nullable=False, index=True)
    role = Column(String, nullable=False, default="viewer")
    token = Column(String, unique=True, nullable=False, default=lambda: secrets.token_urlsafe(32))
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=True, index=True)
    workspace = relationship("Workspace")
    invited_by_id = Column(String, ForeignKey("users.id"), nullable=True)
    invited_by = relationship("User", foreign_keys=[invited_by_id])
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc) + timedelta(days=INVITE_EXPIRY_DAYS),
    )
    accepted_at = Column(DateTime(timezone=True), nullable=True)

    def is_valid(self) -> bool:
        if self.accepted_at is not None:
            return False
        expires_at = self.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) < expires_at

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "email": self.email,
            "role": self.role,
            "invited_by": self.invited_by.name if self.invited_by else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "accepted": self.accepted_at is not None,
        }


class Domain(Base):
    """
    A registered target domain and its ownership-verification state.

    Nyxel previously had no technical proof that whoever launched a scan
    actually controlled the target -- "authorization" was either free-text
    self-declaration or a locally-signed file (see core/authorization.py),
    neither of which touches the target itself. This closes that gap the
    same way Google Search Console / Let's Encrypt / Bing Webmaster Tools
    do: register a domain, get a one-time token, prove control of it via
    DNS TXT record, a well-known file, or a <meta> tag -- see
    core/domain_verification.py for the actual checks. A domain only needs
    to be verified once; server.py's /api/scan/start then requires any
    public-hostname DAST target to match an already-verified row here
    before it will scan it. This does NOT apply to IP/localhost/internal
    targets, which have no DNS/web presence to verify against -- those
    still go through the existing self-declared/signed-file authorization.
    """
    __tablename__ = "domains"
    # Verification is per workspace: one customer proving example.com must
    # not let another customer scan it.
    __table_args__ = (UniqueConstraint("workspace_id", "hostname", name="uq_domains_workspace_hostname"),)

    id = Column(String, primary_key=True, default=_uuid)
    hostname = Column(String, nullable=False, index=True)
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=True, index=True)
    owner_id = Column(String, ForeignKey("users.id"), nullable=False)
    owner = relationship("User")
    verification_token = Column(String, nullable=False, default=lambda: secrets.token_hex(16))
    verification_method = Column(String, nullable=True)  # "dns" | "file" | "meta", set once verified
    verified = Column(Boolean, nullable=False, default=False)
    verified_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "owner": self.owner.name if self.owner else None,
            "verification_token": self.verification_token,
            "verification_method": self.verification_method,
            "verified": self.verified,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class GithubConnection(Base):
    """
    One connected GitHub App installation per Nyxel user, so Code Review can
    import a repo directly instead of requiring a manual zip upload.

    Deliberately built on a GitHub APP installation, not a plain OAuth App
    user token: an OAuth App's "repo" scope is all-or-nothing across the
    whole account (every public AND private repo the user can see) with
    no way to narrow it, which is far more access than a scanner that
    only needs to read one repo's source should ever hold. A GitHub App
    installation is scoped by GitHub itself to exactly the repositories
    the user selected during install ("All repositories" or specific
    ones) -- Nyxel's own API calls are then physically incapable of
    reaching anything outside that set, enforced by GitHub, not by Nyxel's
    own restraint.

    No user token is stored here at all, encrypted or otherwise -- unlike
    the OAuth flow this replaced, a GitHub App authenticates per-request
    by minting a short-lived installation access token on demand (see
    core/github_integration.py's get_installation_token()), signed via a
    JWT built from the App's own private key (which lives on disk per
    GITHUB_APP_PRIVATE_KEY_PATH, not in this database at all). Only the
    installation_id -- an identifier, not a credential -- needs to
    persist.
    """
    __tablename__ = "github_connections"

    id = Column(String, primary_key=True, default=_uuid)
    user_id = Column(String, ForeignKey("users.id"), unique=True, nullable=False)
    user = relationship("User")
    installation_id = Column(String, nullable=False)
    account_login = Column(String, nullable=False)  # the GitHub user/org the App is installed on
    repository_selection = Column(String, nullable=True)  # "all" | "selected", as GitHub reports it
    connected_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "account_login": self.account_login,
            "repository_selection": self.repository_selection,
            "connected_at": self.connected_at.isoformat() if self.connected_at else None,
        }


_SEVERITY_ORDER = ("Info", "Low", "Medium", "High", "Critical")


class NotificationIntegration(Base):
    """
    A webhook Nyxel posts a message to when a scan completes, if that scan's
    highest severity finding meets min_severity. Two flavors share this one
    table rather than separate models: 'slack' (Slack's incoming-webhook
    payload shape) and 'webhook' (a plain JSON POST for anything else --
    Jira automation rules, Microsoft Teams, a custom receiver, etc. can all
    consume a generic payload without Nyxel needing to speak their specific
    API). No email integration yet -- this codebase has no SMTP/email-
    provider config anywhere to build on, which is a meaningfully bigger
    addition than "POST to a URL"; left for later rather than half-built
    here.

    Visible to and triggered for every user, not scoped to whoever created
    it -- this is a small-team tool where a Slack channel or webhook
    receiver is typically shared infrastructure ("the security channel"),
    not a personal notification preference. user_id is kept only to know
    who to credit/contact about a given integration, matching the pattern
    GithubConnection already uses.
    """
    __tablename__ = "notification_integrations"

    id = Column(String, primary_key=True, default=_uuid)
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=True, index=True)
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    user = relationship("User")
    type = Column(String, nullable=False)  # "slack" | "webhook"
    name = Column(String, nullable=False)  # operator-chosen label, e.g. "Security channel"
    # Encrypted at rest -- a Slack incoming-webhook or generic webhook URL
    # is a bearer-token-equivalent secret (whoever holds it can post into
    # that channel/receiver), not an identifier. See crypto.py.
    url = Column(EncryptedString, nullable=False)
    min_severity = Column(String, nullable=False, default="Info")  # one of _SEVERITY_ORDER
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_triggered_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String, nullable=True)  # "success" | "failed" | None (never triggered)
    last_error = Column(String, nullable=True)

    def meets_threshold(self, severity: str) -> bool:
        try:
            return _SEVERITY_ORDER.index(severity) >= _SEVERITY_ORDER.index(self.min_severity)
        except ValueError:
            return True  # an unrecognized severity label fails open (notify) rather than silently never firing

    def masked_url(self) -> str:
        """Scheme+host visible (enough to recognize which integration this
        is), path/query redacted -- for a Slack incoming-webhook URL that's
        exactly where the actual bearer-token-equivalent secret lives.
        Shown to every team member via to_public_dict() instead of the raw
        URL; the real self.url is still used server-side to actually send
        notifications."""
        from urllib.parse import urlparse
        try:
            parsed = urlparse(self.url)
            if not parsed.scheme or not parsed.netloc:
                return "***"
            return f"{parsed.scheme}://{parsed.netloc}/***"
        except Exception:
            return "***"

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.type,
            "name": self.name,
            "url": self.masked_url(),
            "min_severity": self.min_severity,
            "active": self.active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_triggered_at": self.last_triggered_at.isoformat() if self.last_triggered_at else None,
            "last_status": self.last_status,
            # Error text from the HTTP client embeds the full webhook URL,
            # whose path IS the secret for Slack-style webhooks.
            "last_error": self.last_error.replace(self.url, self.masked_url()) if self.last_error and self.url else self.last_error,
        }


class CreditEntry(Base):
    """One line of a workspace's credit ledger. The balance is the sum of
    delta; nothing is ever updated or deleted, so every grant, purchase,
    scan charge and refund stays traceable."""
    __tablename__ = "credit_entries"

    id = Column(String, primary_key=True, default=_uuid)
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=False, index=True)
    delta = Column(Integer, nullable=False)  # + grant/purchase/refund, - scan
    kind = Column(String, nullable=False)  # trial | purchase | scan | refund | manual
    scan_id = Column(String, nullable=True, index=True)
    payment_order_id = Column(String, nullable=True)
    note = Column(String, nullable=True)
    created_by_id = Column(String, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "delta": self.delta,
            "kind": self.kind,
            "scan_id": self.scan_id,
            "note": self.note,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class PaymentOrder(Base):
    """A credit-pack purchase, keyed by the payment provider's order id.
    Credits are granted exactly once, when status moves to "paid" -- from
    whichever arrives first, the browser's signed confirmation or the
    provider's webhook."""
    __tablename__ = "payment_orders"

    id = Column(String, primary_key=True)  # provider order id, e.g. order_XXXX
    provider = Column(String, nullable=False, default="razorpay")
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=False, index=True)
    created_by_id = Column(String, ForeignKey("users.id"), nullable=True)
    pack_id = Column(String, nullable=False)
    credits = Column(Integer, nullable=False)
    amount = Column(Integer, nullable=False)  # smallest currency unit (cents/paise)
    currency = Column(String, nullable=False)
    status = Column(String, nullable=False, default="created")  # created | paid
    payment_id = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    paid_at = Column(DateTime(timezone=True), nullable=True)

    def to_public_dict(self) -> dict:
        return {
            "id": self.id,
            "pack_id": self.pack_id,
            "credits": self.credits,
            "amount": self.amount,
            "currency": self.currency,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "paid_at": self.paid_at.isoformat() if self.paid_at else None,
        }


class ScanJob(Base):
    """A scan's place in the queue and its lifecycle, kept in the database so
    a server restart neither loses queued scans nor silently swallows the
    credits of scans it interrupted. The live view (logs, module progress)
    stays in server memory; this is the durable record.

    request holds the scan request, which can include test credentials and
    session cookies, so it's encrypted at rest and cleared once the scan
    has started."""
    __tablename__ = "scan_jobs"

    id = Column(String, primary_key=True)  # the scan_id
    workspace_id = Column(String, ForeignKey("workspaces.id"), nullable=False, index=True)
    created_by_id = Column(String, ForeignKey("users.id"), nullable=True)
    operator = Column(String, nullable=True)
    scan_type = Column(String, nullable=True)
    target = Column(String, nullable=True)
    status = Column(String, nullable=False, default="queued", index=True)
    # queued | running | completed | failed | stopped | interrupted
    request = Column(EncryptedString, nullable=True)
    authorization = Column(EncryptedString, nullable=True)
    openapi_spec_path = Column(String, nullable=True)
    credits_charged = Column(Integer, nullable=False, default=0)
    error = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
