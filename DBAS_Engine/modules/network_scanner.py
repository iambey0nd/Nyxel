import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Dict, Any, List, Optional

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

# Services that are inherently dangerous to expose directly (no firewall/VPN
# in front of them) because they either carry no authentication by default,
# transmit credentials in plaintext, or grant remote code execution/admin
# access once reached -- keyed by the nmap-reported service name (lowercase
# substring match, since nmap's own naming varies by version/probe) rather
# than port number alone, since port number alone is trivially wrong for a
# service moved off its default port.
_RISKY_SERVICES = {
    "telnet": ("Critical", "Telnet transmits credentials and session data in plaintext and has no built-in encryption or modern authentication."),
    "ftp": ("High", "FTP transmits credentials in plaintext and commonly allows anonymous access if misconfigured."),
    "rexec": ("Critical", "Legacy remote-execution protocol with no meaningful authentication."),
    "rlogin": ("Critical", "Legacy remote-login protocol with no meaningful authentication."),
    "vnc": ("Critical", "VNC often ships with weak or no authentication and grants full remote desktop control if reached."),
    "ms-wbt-server": ("High", "RDP exposed directly to the internet is a top initial-access vector (credential stuffing, BlueKeep-class RCEs)."),
    "microsoft-ds": ("High", "SMB exposed directly to the internet is a top initial-access/lateral-movement vector (EternalBlue-class RCEs)."),
    "netbios-ssn": ("High", "NetBIOS/SMB session service should never be reachable from outside a trusted network."),
    "mysql": ("Critical", "A directly reachable MySQL port invites credential-stuffing/brute-force and, if misconfigured, unauthenticated access."),
    "ms-sql-s": ("Critical", "A directly reachable MSSQL port invites credential-stuffing/brute-force and, if misconfigured, unauthenticated access."),
    "postgresql": ("Critical", "A directly reachable PostgreSQL port invites credential-stuffing/brute-force and, if misconfigured, unauthenticated access."),
    "oracle-tns": ("Critical", "A directly reachable Oracle listener invites credential-stuffing/brute-force and, if misconfigured, unauthenticated access."),
    "mongodb": ("Critical", "MongoDB historically ships with no authentication enabled by default -- directly reachable instances are routinely found and wiped by mass-scanning bots."),
    "redis": ("Critical", "Redis has no authentication by default -- a directly reachable instance is a well-known path to full server compromise (e.g. writing an SSH key or cron job via Redis commands)."),
    "memcached": ("Critical", "Memcached has no authentication and is a well-known DDoS reflection/amplification vector when reachable from the internet."),
    "elasticsearch": ("Critical", "Elasticsearch has no authentication by default on older versions -- directly reachable instances are routinely scraped or wiped by mass-scanning bots."),
    "couchdb": ("Critical", "CouchDB's HTTP admin API has shipped with weak default authentication -- directly reachable instances are a common compromise vector."),
    "nfs": ("High", "NFS exports reachable from outside a trusted network can expose the entire filesystem to anyone who can guess an export path."),
    "docker": ("Critical", "An unauthenticated Docker API grants anyone who can reach it the ability to run arbitrary containers with host-level access."),
    "hadoop": ("High", "Hadoop's web UIs/APIs have historically shipped without authentication and are a common target for cryptomining compromise."),
    "rtsp": ("Medium", "Exposed RTSP (common on IP cameras/DVRs) frequently has weak or default credentials."),
    "snmp": ("Medium", "SNMP with default community strings ('public'/'private') leaks device configuration and can allow remote reconfiguration."),
}

# Ports where nmap's service-name guess is unreliable enough (or the banner
# is blocked, e.g. "tcpwrapped") that we fall back to a port-number lookup
# for the same risky-service set above, so TCP-wrapped/firewalled services
# on their standard port are still flagged rather than silently skipped.
_RISKY_PORTS = {
    23: "telnet", 21: "ftp", 512: "rexec", 513: "rlogin", 5900: "vnc",
    3389: "ms-wbt-server", 445: "microsoft-ds", 139: "netbios-ssn",
    3306: "mysql", 1433: "ms-sql-s", 5432: "postgresql", 1521: "oracle-tns",
    27017: "mongodb", 6379: "redis", 11211: "memcached", 9200: "elasticsearch",
    5984: "couchdb", 2049: "nfs", 2375: "docker", 2376: "docker",
    50070: "hadoop", 8088: "hadoop", 554: "rtsp", 161: "snmp",
}


class NetworkScannerModule(BaseModule):
    """
    Network reconnaissance: TCP port scan + service/version detection against
    a single host, via nmap (https://nmap.org). Flags services that are
    inherently risky to expose directly (unauthenticated-by-default
    databases/admin APIs, plaintext remote-access protocols) -- every open
    port is recorded in self.results["open_ports"] for visibility, but only
    the risky ones generate a PoC finding; a reachable port 80/443/22 is
    normal and not, by itself, a vulnerability.

    self.target is a single host (hostname or IP) -- not a URL, directory,
    or CIDR range. Scanning a whole subnet raises the same
    authorization/scope questions as scanning someone else's host one at a
    time, multiplied, so it's deliberately out of scope for this first cut;
    scan one host per run.

    Requires the `nmap` binary. Reimplementing a TCP connect/SYN scanner and
    a service-fingerprint database from scratch was deliberately NOT done
    here, for the same reason modules/container_scanner.py shells out to
    trivy instead of reimplementing OS-package CVE matching: nmap's service
    detection (-sV) is a purpose-built, constantly-updated fingerprint
    database that a hand-rolled banner-grab would not come close to
    matching.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.results = {
            "host": self.target,
            "nmap_installed": False,
            "open_ports": [],
            "findings": [],
        }
        # Covers every port in nmap's own --top-ports list without a full
        # 1-65535 sweep, which can take many minutes per host.
        self.top_ports = self.config.get("network_top_ports", 1000)
        self.scan_timeout = self.config.get("network_scan_timeout", 180)

    def _get_nmap_path(self) -> str:
        return shutil.which("nmap") or ""

    def _check_nmap_installed(self) -> bool:
        path = self._get_nmap_path()
        if not path:
            return False
        try:
            proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15)
            return proc.returncode == 0
        except Exception:
            return False

    def _classify(self, service_name: str, port: int) -> Optional[tuple]:
        name = (service_name or "").lower()
        for key, (severity, reason) in _RISKY_SERVICES.items():
            if key in name:
                return severity, reason
        fallback_name = _RISKY_PORTS.get(port)
        if fallback_name and fallback_name in _RISKY_SERVICES:
            return _RISKY_SERVICES[fallback_name]
        return None

    def _log_finding(self, host: str, port: int, service_name: str, product: str,
                      version: str, severity: str, reason: str):
        service_label = service_name or "unknown"
        banner = " ".join(p for p in (product, version) if p) or "version unknown"
        finding_entry = {
            "host": host,
            "port": port,
            "service": service_label,
            "banner": banner,
            "severity": severity,
            "reason": reason,
        }
        self.results["findings"].append(finding_entry)

        req_data = {
            "url": f"tcp://{host}:{port}",
            "method": "NETWORK_SCAN",
            "headers": {
                "Host": host,
                "Port": str(port),
                "Service": service_label,
            },
            "data": {
                "code_snippet": f"{host}:{port} ({service_label}, {banner})",
                "remediation": (
                    f"{reason}\n\nRestrict access via firewall/security-group rules so this port is only "
                    f"reachable from trusted networks (a VPN or bastion host), or disable the service "
                    f"entirely if it isn't needed on this host."
                ),
            },
        }
        self.log_poc_event(
            name="Network_Exposed_Service",
            request_data=req_data,
            success_metric=(
                f"Host '{host}' exposes {service_label} on port {port}/tcp ({banner}) directly"
            ),
            severity=severity,
        )

    def run(self) -> Dict[str, Any]:
        print(f"    [Network Scanner] Scanning host: {self.target}")

        # self.target becomes an nmap argv element; anything that isn't a
        # plain host (e.g. "--script=/path/x.nse") would be parsed as an
        # nmap option and can execute arbitrary code.
        from core.target_policy import is_valid_host
        if not is_valid_host(self.target):
            msg = f"'{self.target}' is not a valid hostname or IP address; nothing was scanned."
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        if not self._check_nmap_installed():
            msg = (
                "nmap is not installed or not runnable -- Network Scanner cannot audit open ports "
                "without it. Install it (see https://nmap.org/download.html) and re-run; nothing was "
                "scanned."
            )
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results
        self.results["nmap_installed"] = True

        nmap_path = self._get_nmap_path()
        try:
            proc = subprocess.run(
                [nmap_path, "-sV", "-T4", "--top-ports", str(self.top_ports),
                 "--host-timeout", f"{self.scan_timeout}s", "-oX", "-", self.target],
                capture_output=True, text=True, timeout=self.scan_timeout + 30,
            )
        except subprocess.TimeoutExpired:
            msg = f"nmap timed out after {self.scan_timeout}s scanning '{self.target}'."
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results
        except Exception as e:
            msg = f"Failed to run nmap against '{self.target}': {e}"
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        if proc.returncode != 0 or not proc.stdout.strip():
            msg = f"nmap could not scan '{self.target}': {proc.stderr.strip()[:500] or 'unknown error'}"
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        try:
            root = ET.fromstring(proc.stdout)
        except ET.ParseError:
            msg = f"nmap produced unparseable output scanning '{self.target}'."
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        for host_el in root.findall("host"):
            status = host_el.find("status")
            if status is not None and status.get("state") != "up":
                continue
            address_el = host_el.find("address")
            host_ip = address_el.get("addr") if address_el is not None else self.target

            ports_el = host_el.find("ports")
            if ports_el is None:
                continue
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                port_num = int(port_el.get("portid"))
                proto = port_el.get("protocol", "tcp")
                service_el = port_el.find("service")
                service_name = service_el.get("name") if service_el is not None else ""
                product = service_el.get("product", "") if service_el is not None else ""
                version = service_el.get("version", "") if service_el is not None else ""

                self.results["open_ports"].append({
                    "host": host_ip,
                    "port": port_num,
                    "protocol": proto,
                    "service": service_name,
                    "product": product,
                    "version": version,
                })

                classification = self._classify(service_name, port_num)
                if classification:
                    severity, reason = classification
                    self._log_finding(host_ip, port_num, service_name, product, version, severity, reason)

        print(f"    [Network Scanner] Completed. {len(self.results['open_ports'])} open port(s) found on "
              f"'{self.target}'. {len(self.results['findings'])} risky exposure(s) flagged.")
        return self.results
