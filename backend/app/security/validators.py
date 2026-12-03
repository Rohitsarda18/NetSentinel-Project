"""Input validation and authorized target scope enforcement."""

import ipaddress
import re
from urllib.parse import urlparse

VALID_PROTOCOLS = {"TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS", "OTHER"}
VALID_INCIDENT_STATUSES = {"Detected", "Open", "Investigating", "Resolved", "False Positive"}
VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}
SAFE_BPF_RE = re.compile(r"^[a-zA-Z0-9\s\.\:\-\(\)\/]{0,120}$")
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\.\-]{0,127}$")


def validate_ip_or_cidr(value: str) -> str:
    """Validate an IPv4/IPv6 address, CIDR range, or localhost hostname."""
    cleaned = (value or "").strip()
    if cleaned.lower() == "localhost":
        return "localhost"
    try:
        ipaddress.ip_network(cleaned, strict=False)
        return cleaned
    except ValueError as exc:
        raise ValueError(f"Invalid IP address or CIDR target: {cleaned}") from exc


def is_target_in_authorized_lab(target: str, authorized_targets: list[str]) -> bool:
    """Verify target IP/CIDR/hostname is explicitly listed in authorized lab targets."""
    cleaned = (target or "").strip().lower()
    if not cleaned:
        return False

    if cleaned in [t.strip().lower() for t in authorized_targets]:
        return True

    # Resolve IP against authorized CIDRs
    try:
        target_net = (
            ipaddress.ip_network("127.0.0.1/32")
            if cleaned == "localhost"
            else ipaddress.ip_network(cleaned, strict=False)
        )
    except ValueError:
        return False

    for allowed in authorized_targets:
        allowed_clean = allowed.strip().lower()
        if allowed_clean == "localhost":
            allowed_clean = "127.0.0.1/32"
        try:
            allowed_net = ipaddress.ip_network(allowed_clean, strict=False)
            if target_net.version == allowed_net.version and target_net.subnet_of(allowed_net):
                return True
        except ValueError:
            continue
    return False


def is_web_target_authorized(url: str, authorized_web_targets: list[str]) -> tuple[bool, str]:
    """Validate URL scheme/host and confirm it matches authorized web targets."""
    try:
        parsed = urlparse((url or "").strip())
    except Exception:
        return False, "Malformed URL."

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False, "Only http:// or https:// URLs with a valid host are allowed."

    normalized_origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    allowed_origins = set()
    for entry in authorized_web_targets:
        p = urlparse(entry.strip())
        if p.scheme and p.netloc:
            allowed_origins.add(f"{p.scheme.lower()}://{p.netloc.lower()}")

    if normalized_origin in allowed_origins:
        return True, normalized_origin

    # Allow localhost / 127.0.0.1 on any port if explicitly listed by prefix or host
    if parsed.hostname in {"127.0.0.1", "localhost"} and any(
        urlparse(a).hostname in {"127.0.0.1", "localhost"} for a in authorized_web_targets
    ):
        return True, normalized_origin

    return (
        False,
        f"Target '{normalized_origin}' is outside AUTHORIZED_WEB_TARGETS. "
        "Add the authorized application origin in Settings before assessing.",
    )


def validate_bpf_filter(bpf_filter: str | None) -> str:
    """Validate a BPF filter string against a safe allowlist pattern."""
    if not bpf_filter:
        return ""
    cleaned = bpf_filter.strip()
    if not SAFE_BPF_RE.match(cleaned) or ";" in cleaned or "`" in cleaned or "$" in cleaned:
        raise ValueError("Invalid characters in BPF filter expression.")
    return cleaned


def validate_port(port_val) -> int | None:
    """Parse and validate a TCP/UDP port number (1-65535)."""
    if port_val in (None, ""):
        return None
    port = int(port_val)
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")
    return port
