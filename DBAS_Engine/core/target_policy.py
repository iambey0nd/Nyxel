"""
Which hosts a scan launched through the API may point at.

Two separate concerns, both enforced at /api/scan/start before any module
runs:

1. Well-formedness. Network/Container targets are handed to external
   binaries (nmap, trivy) as an argv element; a "target" like
   --script=/path/evil.nse is parsed by nmap as an option, not a host, and
   runs arbitrary Lua. Only a real hostname or IP literal is accepted.

2. Destination. A hosted Nyxel instance must not become a pivot into its
   own network: loopback, private ranges, and especially the cloud
   metadata service (169.254.169.254) are reachable from the server but
   not from the operator's laptop. Link-local is always refused (there is
   no legitimate scan target there); other internal ranges are refused
   unless DBAS_ALLOW_INTERNAL_TARGETS is set -- run_nyxel.sh sets it, since
   scanning localhost/LAN apps is the normal local-install use case.

This check resolves DNS once at scan start. It does not stop DNS
rebinding mid-scan or a crawled redirect into an internal address; a real
hosted deployment should also block internal egress at the network layer.
"""
import ipaddress
import os
import re
import socket
from typing import List, Optional

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^(?=.{{1,253}}\.?$){_LABEL}(\.{_LABEL})*\.?$", re.IGNORECASE)


class TargetPolicyError(Exception):
    pass


def canonical_ip(host: str) -> Optional[ipaddress._BaseAddress]:
    """The IP a literal host denotes, including the decimal/hex/octal/short
    IPv4 spellings (e.g. "134744072" == 8.8.8.8) that the OS resolver
    accepts but ipaddress.ip_address() rejects. None for a real hostname."""
    h = host.strip().strip("[]")
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(h))
        except (OSError, ValueError):
            return None
    if ip.version == 6 and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_valid_host(host: str) -> bool:
    if not host or host.startswith("-"):
        return False
    return canonical_ip(host) is not None or bool(_HOSTNAME_RE.match(host))


def internal_targets_allowed() -> bool:
    from core.mode import is_saas
    # A public multi-tenant service must never let customers aim it at its
    # own network, whatever the operator's lab setting says.
    if is_saas():
        return False
    return os.getenv("DBAS_ALLOW_INTERNAL_TARGETS", "").strip().lower() in ("1", "true", "yes")


def _blocked_reason(ip) -> Optional[str]:
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_link_local:
        return f"{ip} is a link-local address (this includes the cloud metadata service)"
    if internal_targets_allowed():
        return None
    if ip.is_loopback or ip.is_private or ip.is_reserved or ip.is_unspecified or ip.is_multicast:
        return (f"{ip} is an internal address; set DBAS_ALLOW_INTERNAL_TARGETS=1 on the server "
                f"to allow scanning loopback/private networks")
    return None


def _resolve(host: str) -> List:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return []
    ips = []
    for info in infos:
        try:
            ips.append(ipaddress.ip_address(info[4][0].split("%")[0]))
        except ValueError:
            continue
    return ips


def check_target_host(host: str) -> None:
    """Raise TargetPolicyError if host is malformed or points somewhere a
    scan launched through the API must not reach."""
    if not is_valid_host(host):
        raise TargetPolicyError(f"'{host}' is not a valid hostname or IP address.")
    literal = canonical_ip(host)
    for ip in ([literal] if literal else _resolve(host)):
        reason = _blocked_reason(ip)
        if reason:
            raise TargetPolicyError(f"Refusing to scan '{host}': {reason}.")


def lab_targets() -> List[str]:
    """Hostnames the server operator lists in NYXEL_LAB_TARGETS
    (comma-separated), e.g. deliberately vulnerable practice sites such as
    testphp.vulnweb.com that nobody scanning them can verify ownership of.
    Admins may scan these without domain verification; see
    lab_target_allowed()."""
    raw = os.environ.get("NYXEL_LAB_TARGETS", "")
    hosts = []
    for part in raw.split(","):
        h = part.strip().lower().rstrip(".")
        if h and is_valid_host(h):
            hosts.append(h)
    return hosts


def lab_target_allowed(host: str, role: str, is_default_workspace: bool) -> bool:
    """True if `host` is an operator-listed lab target and the caller may
    use it: an admin, and in SaaS mode only an admin of the operator's own
    (default) workspace, so customers can never scan unverified sites."""
    from .mode import is_saas
    if role != "admin":
        return False
    if is_saas() and not is_default_workspace:
        return False
    return host.lower().rstrip(".") in lab_targets()
