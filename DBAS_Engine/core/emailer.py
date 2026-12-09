"""
Outgoing email (verification links, password resets, invites).

Configured with SMTP settings, which every provider offers (Resend, Postmark,
Amazon SES, Brevo, Gmail with an app password):

  NYXEL_SMTP_HOST, NYXEL_SMTP_PORT (default 587), NYXEL_SMTP_USER,
  NYXEL_SMTP_PASSWORD, NYXEL_EMAIL_FROM (e.g. "Nyxel <no-reply@example.com>")

Without NYXEL_SMTP_HOST, messages are printed to the server console instead,
which is enough for local development and self-hosted installs. SaaS mode
refuses to start sign-ups without SMTP (see email_configured()).
"""
import os
import smtplib
import ssl
from email.message import EmailMessage


class EmailError(Exception):
    pass


def email_configured() -> bool:
    return bool(os.getenv("NYXEL_SMTP_HOST", "").strip())


def frontend_url() -> str:
    return os.getenv("DBAS_FRONTEND_URL", "http://localhost:8443").rstrip("/")


def send_email(to: str, subject: str, body: str) -> None:
    """Sends a plain-text email, or prints it when SMTP isn't configured.
    Raises EmailError on delivery failure, with a message safe to log (no
    credentials)."""
    if not email_configured():
        print(
            "=" * 78 + f"\n[email] (SMTP not configured; printing instead)\n"
            f"To: {to}\nSubject: {subject}\n\n{body}\n" + "=" * 78
        )
        return

    msg = EmailMessage()
    msg["From"] = os.getenv("NYXEL_EMAIL_FROM") or os.getenv("NYXEL_SMTP_USER", "")
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)

    host = os.getenv("NYXEL_SMTP_HOST", "").strip()
    port = int(os.getenv("NYXEL_SMTP_PORT", "587"))
    user = os.getenv("NYXEL_SMTP_USER", "")
    password = os.getenv("NYXEL_SMTP_PASSWORD", "")
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=15, context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(host, port, timeout=15)
            server.starttls(context=ssl.create_default_context())
        with server:
            if user:
                server.login(user, password)
            server.send_message(msg)
    except (smtplib.SMTPException, OSError) as e:
        raise EmailError(f"Email delivery failed ({type(e).__name__}).") from e
