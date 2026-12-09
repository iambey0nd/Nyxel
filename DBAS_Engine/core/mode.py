"""
Deployment mode switch.

NYXEL_MODE=saas turns Nyxel into a public multi-tenant service:
  - anyone can sign up; each sign-up gets its own workspace
  - email must be verified before scanning
  - internal/private targets are never allowed (DBAS_ALLOW_INTERNAL_TARGETS
    is ignored) and every network target must be a verified domain
  - (phase 3) scans cost credits

Unset (the default, "selfhosted") keeps the single-team behaviour: the first
account is created with the console setup token, everyone else joins by
invite, and internal targets can be enabled for lab/demo use.
"""
import os


def mode() -> str:
    value = os.getenv("NYXEL_MODE", "").strip().lower()
    return "saas" if value == "saas" else "selfhosted"


def is_saas() -> bool:
    return mode() == "saas"
