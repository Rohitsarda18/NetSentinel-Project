"""Network Intelligence & Authorized Nmap Asset Discovery Service."""

from datetime import datetime, timezone
import json
import logging
import shutil
from typing import Any

import nmap

from ..models import NetworkAsset, db
from ..security.validators import is_target_in_authorized_lab, validate_ip_or_cidr

logger = logging.getLogger("netsentinel.intel")


def run_authorized_nmap_discovery(
    target: str,
    authorized_targets: list[str],
    scan_profile: str = "quick",
) -> dict[str, Any]:
    """Run Nmap host/port discovery strictly against explicitly authorized lab targets."""
    cleaned_target = validate_ip_or_cidr(target)
    if not is_target_in_authorized_lab(cleaned_target, authorized_targets):
        raise PermissionError(
            f"Target '{cleaned_target}' is not inside AUTHORIZED_LAB_TARGETS. "
            "Authorized scanning only."
        )

    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        raise RuntimeError("Nmap binary not found on PATH.")

    scanner = nmap.PortScanner()
    # Non-intrusive discovery arguments (TCP connect scan on top ports, no OS root requirement)
    if scan_profile == "service":
        args = "-sT -sV -T4 --top-ports 50"
    else:
        args = "-sT -T4 --top-ports 25"

    scanner.scan(hosts=cleaned_target, arguments=args)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    assets_saved = []

    for host in scanner.all_hosts():
        host_data = scanner[host]
        hostname = host_data.hostname() or None
        state = host_data.state().upper()
        open_ports = []
        services = []

        for proto in host_data.all_protocols():
            for port in sorted(host_data[proto].keys()):
                p_info = host_data[proto][port]
                if p_info.get("state") == "open":
                    open_ports.append(int(port))
                    services.append(
                        {
                            "port": int(port),
                            "protocol": proto.upper(),
                            "service": p_info.get("name") or "unknown",
                            "product": p_info.get("product") or "",
                            "version": p_info.get("version") or "",
                        }
                    )

        asset = NetworkAsset.query.filter_by(ip_address=host).first()
        if not asset:
            asset = NetworkAsset(
                ip_address=host,
                hostname=hostname,
                open_ports_json=json.dumps(open_ports),
                services_json=json.dumps(services),
                status="UP" if state == "UP" else "UNKNOWN",
                discovery_method="NMAP",
                is_authorized_target=True,
                first_seen=now,
                last_seen=now,
            )
            db.session.add(asset)
        else:
            asset.hostname = hostname or asset.hostname
            asset.open_ports_json = json.dumps(open_ports)
            asset.services_json = json.dumps(services)
            asset.status = "UP" if state == "UP" else asset.status
            asset.discovery_method = "NMAP"
            asset.last_seen = now

        db.session.flush()
        assets_saved.append(asset.to_dict())

    db.session.commit()
    return {
        "target": cleaned_target,
        "scan_profile": scan_profile,
        "command_line": scanner.command_line(),
        "hosts_discovered": len(assets_saved),
        "assets": assets_saved,
    }
