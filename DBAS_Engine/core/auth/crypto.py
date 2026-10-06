"""
Encryption-at-rest for secrets Nyxel's own database stores on an
operator's behalf -- as opposed to target credentials a scan uses
in-memory (session cookies, scan passwords), which are a separate,
already-documented tradeoff (they land in plaintext inside PoC evidence
in a scan report BY DESIGN, since the report has to prove the finding;
see report_manager.py's file-permission hardening for that case instead).

This module is for things like a Slack/webhook URL
(NotificationIntegration.url) -- a bearer-token-equivalent secret that
sits in the database indefinitely and has no reason to ever be stored in
plaintext.

Key handling mirrors security.py's JWT signing key exactly, same stated
tradeoff: DBAS_SECRETS_KEY env var if set (required for a real multi-
instance deployment -- every instance must share the same key or it
can't decrypt what another instance encrypted), otherwise a locally
generated key persisted to config/.secrets_encryption_key, chmod 0600.
This is NOT real key management (HSM/KMS/secret store) -- it's what
stops the key from being a different random value on every process
restart, which would make every previously-encrypted row permanently
undecryptable.
"""
import base64
import os

from cryptography.fernet import Fernet, InvalidToken

_SECRETS_KEY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config", ".secrets_encryption_key"
)


def _get_or_create_fernet_key() -> bytes:
    env_key = os.getenv("DBAS_SECRETS_KEY")
    if env_key:
        return env_key.encode("utf-8")
    if os.path.exists(_SECRETS_KEY_PATH):
        with open(_SECRETS_KEY_PATH, "rb") as f:
            key = f.read().strip()
        if key:
            return key
    key = Fernet.generate_key()
    os.makedirs(os.path.dirname(_SECRETS_KEY_PATH), exist_ok=True)
    with open(_SECRETS_KEY_PATH, "wb") as f:
        f.write(key)
    try:
        os.chmod(_SECRETS_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


_FERNET = Fernet(_get_or_create_fernet_key())


def encrypt_secret(plaintext: str) -> str:
    if plaintext is None:
        return plaintext
    return _FERNET.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(value: str) -> str:
    """Decrypts a value this module encrypted. Falls back to returning
    the value UNCHANGED if it doesn't look like our own ciphertext --
    this is a migration safety net: a row written before encryption was
    added (or restored from a backup taken before then) still reads back
    as its original plaintext instead of raising, rather than treating a
    pre-existing, legitimate value as corrupt."""
    if value is None:
        return value
    try:
        return _FERNET.decrypt(value.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError, base64.binascii.Error):
        return value
