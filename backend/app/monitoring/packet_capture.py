"""Thread-safe Scapy packet metadata capture and safe DEMO traffic stream.

Captures ONLY packet headers and non-sensitive metadata (IPs, ports, protocol,
packet size, TCP flags, DNS query names, HTTP method/host header, TLS SNI).
Never collects or persists passwords, cookies, authorization headers, tokens,
or private message bodies.
"""

from datetime import datetime, timezone
import logging
import os
import random
import socket
import threading
import time
from typing import Any, Callable

import psutil

# Ensure Scapy config directory resolves to a writable location
os.environ.setdefault("XDG_CONFIG_HOME", "/tmp")

logger = logging.getLogger("netsentinel.monitoring")

try:
    from scapy.all import DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw, conf, get_if_list, sniff
    SCAPY_AVAILABLE = True
except Exception as exc:  # pragma: no cover
    SCAPY_AVAILABLE = False
    logger.warning("Scapy import issue: %s", exc)


def discover_interfaces(authorized_interfaces: list[str] | None = None) -> list[dict[str, Any]]:
    """Discover local network interfaces via psutil + Scapy with authorization flags."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    scapy_ifaces = set(get_if_list()) if SCAPY_AVAILABLE else set()
    auth_set = set(authorized_interfaces or [])

    discovered = []
    for name, addr_list in addrs.items():
        ipv4 = None
        ipv6 = None
        mac = None
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4 = addr.address
            elif addr.family == socket.AF_INET6:
                ipv6 = addr.address.split("%")[0]
            elif getattr(psutil, "AF_LINK", None) and addr.family == psutil.AF_LINK:
                mac = addr.address
        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        speed = st.speed if st else 0
        # Only mark interfaces explicitly in authorized list (or all local if list has '*')
        is_authorized = "*" in auth_set or name in auth_set or not auth_set
        discovered.append(
            {
                "name": name,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "mac": mac,
                "is_up": is_up,
                "speed_mbps": speed,
                "scapy_visible": name in scapy_ifaces,
                "is_authorized": is_authorized,
            }
        )

    # Sort active interfaces with IPv4 first
    discovered.sort(key=lambda x: (not x["is_authorized"], not x["is_up"], not bool(x["ipv4"]), x["name"]))
    return discovered


def extract_packet_metadata(pkt, interface_name: str = "") -> dict[str, Any] | None:
    """Extract strictly non-sensitive metadata from a Scapy packet."""
    src_ip = None
    dst_ip = None
    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src_ip = pkt[IPv6].src
        dst_ip = pkt[IPv6].dst
    else:
        return None

    src_port = None
    dst_port = None
    protocol = "OTHER"
    tcp_flags = None
    dns_query = None
    dns_qtype = None
    http_method = None
    http_host = None
    tls_sni = None

    if pkt.haslayer(TCP):
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
        tcp_flags = str(pkt[TCP].flags)
        protocol = "TCP"
        if dst_port in (443, 8443) or src_port in (443, 8443):
            protocol = "HTTPS"
        elif dst_port in (80, 8080, 8000, 5000, 5050) or src_port in (80, 8080, 8000, 5000, 5050):
            protocol = "HTTP"

        # Parse ONLY HTTP method + Host header (skip cookies/auth/body)
        if protocol == "HTTP" and pkt.haslayer(Raw):
            try:
                raw_bytes = bytes(pkt[Raw].load)[:512]
                text = raw_bytes.decode("ascii", errors="ignore")
                first_line = text.splitlines()[0] if text else ""
                for method in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "):
                    if first_line.startswith(method):
                        http_method = method.strip()
                        break
                for line in text.splitlines()[1:12]:
                    if line.lower().startswith("host:"):
                        http_host = line.split(":", 1)[1].strip()[:255]
                        break
            except Exception:
                pass

    elif pkt.haslayer(UDP):
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)
        protocol = "UDP"
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            protocol = "DNS"
            try:
                qname = pkt[DNSQR].qname
                if isinstance(qname, bytes):
                    dns_query = qname.decode("utf-8", errors="ignore").rstrip(".")[:255]
                else:
                    dns_query = str(qname).rstrip(".")[:255]
                dns_qtype = str(pkt[DNSQR].qtype)
            except Exception:
                pass
        elif dst_port == 53 or src_port == 53:
            protocol = "DNS"
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"

    return {
        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_size": int(len(pkt)),
        "tcp_flags": tcp_flags,
        "dns_query": dns_query,
        "dns_qtype": dns_qtype,
        "http_method": http_method,
        "http_host": http_host,
        "tls_sni": tls_sni,
        "interface_name": interface_name,
        "is_synthetic": False,
    }


class PacketCaptureManager:
    """Thread-safe controller for LIVE Scapy capture and DEMO synthetic stream."""

    def __init__(self, on_event: Callable[[dict[str, Any]], None]):
        self._on_event = on_event
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self.is_running = False
        self.mode = "OFFLINE"  # OFFLINE | LIVE | DEMO
        self.interface_name: str | None = None
        self.session_id: int | None = None
        self.bpf_filter: str = ""
        self.last_error: str | None = None
        self.packets_in_session: int = 0

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "is_running": self.is_running,
                "mode": self.mode,
                "interface_name": self.interface_name,
                "session_id": self.session_id,
                "bpf_filter": self.bpf_filter,
                "last_error": self.last_error,
                "packets_in_session": self.packets_in_session,
                "scapy_available": SCAPY_AVAILABLE,
            }

    def start_live(self, interface_name: str, session_id: int, bpf_filter: str = "") -> tuple[bool, str]:
        """Start real Scapy packet capture on an authorized interface."""
        with self._lock:
            if self.is_running:
                return False, "A monitoring session is already active. Stop it before starting a new one."
            if not SCAPY_AVAILABLE:
                self.last_error = "Scapy is not available in this environment."
                return False, self.last_error

            self._stop_event.clear()
            self.last_error = None
            self.interface_name = interface_name
            self.session_id = session_id
            self.bpf_filter = bpf_filter
            self.packets_in_session = 0
            self.mode = "LIVE"
            self.is_running = True

            self._thread = threading.Thread(
                target=self._run_live_sniff,
                args=(interface_name, bpf_filter),
                daemon=True,
                name=f"netsentinel-live-{interface_name}",
            )
            self._thread.start()
            return True, f"Started live capture on {interface_name}."

    def _run_live_sniff(self, interface_name: str, bpf_filter: str) -> None:
        """Background thread running Scapy sniff in short polling intervals for clean stop."""
        try:
            # Quick permission probe via sniff timeout=1
            while not self._stop_event.is_set():
                sniff_kwargs: dict[str, Any] = {
                    "iface": interface_name,
                    "store": False,
                    "timeout": 1,
                    "prn": self._handle_scapy_packet,
                    "stop_filter": lambda _p: self._stop_event.is_set(),
                }
                if bpf_filter:
                    sniff_kwargs["filter"] = bpf_filter
                sniff(**sniff_kwargs)
        except PermissionError as exc:
            logger.error("Packet capture permission denied on %s: %s", interface_name, exc)
            with self._lock:
                self.last_error = (
                    f"Packet capture requires elevated BPF/root privileges on {interface_name}. "
                    "Run with sudo/capabilities or switch to DEMO mode."
                )
                self.is_running = False
                self.mode = "OFFLINE"
        except OSError as exc:
            msg = str(exc)
            logger.error("OS error during capture on %s: %s", interface_name, msg)
            with self._lock:
                if "Permission denied" in msg or "bpf" in msg.lower() or "Operation not permitted" in msg:
                    self.last_error = (
                        f"BPF capture permission denied on {interface_name} ({msg}). "
                        "Use sudo/BPF permissions for LIVE capture, or use DEMO mode for synthetic traffic."
                    )
                else:
                    self.last_error = f"Capture error on {interface_name}: {msg}"
                self.is_running = False
                self.mode = "OFFLINE"
        except Exception as exc:
            logger.exception("Unexpected error in live capture thread")
            with self._lock:
                self.last_error = f"Capture stopped unexpectedly: {exc}"
                self.is_running = False
                self.mode = "OFFLINE"

    def _handle_scapy_packet(self, pkt) -> None:
        if self._stop_event.is_set():
            return
        meta = extract_packet_metadata(pkt, interface_name=self.interface_name or "")
        if meta:
            meta["session_id"] = self.session_id
            with self._lock:
                self.packets_in_session += 1
            self._on_event(meta)

    def start_demo(self, interface_name: str, session_id: int) -> tuple[bool, str]:
        """Start clearly labeled synthetic DEMO traffic stream."""
        with self._lock:
            if self.is_running:
                return False, "A monitoring session is already active. Stop it first."

            self._stop_event.clear()
            self.last_error = None
            self.interface_name = interface_name
            self.session_id = session_id
            self.bpf_filter = ""
            self.packets_in_session = 0
            self.mode = "DEMO"
            self.is_running = True

            self._thread = threading.Thread(
                target=self._run_demo_stream,
                args=(interface_name,),
                daemon=True,
                name="netsentinel-demo-stream",
            )
            self._thread.start()
            return True, f"Started synthetic DEMO stream on {interface_name}."

    def _run_demo_stream(self, interface_name: str) -> None:
        """Emit realistic synthetic traffic including periodic benign + anomalous bursts."""
        normal_hosts = ["192.168.1.14", "192.168.1.22", "192.168.1.35", "10.0.0.18"]
        servers = ["192.168.1.10", "10.0.0.5", "93.184.216.34", "151.101.1.69"]
        domains = [
            "api.internal.lab",
            "cdn.example.org",
            "auth.corp.local",
            "metrics.service.local",
            "docs.python.org",
        ]
        tick = 0
        while not self._stop_event.is_set():
            tick += 1
            # Emit 2-4 normal packets per tick
            for _ in range(random.randint(2, 4)):
                if self._stop_event.is_set():
                    break
                proto = random.choices(
                    ["HTTPS", "TCP", "DNS", "HTTP", "UDP", "ICMP"],
                    weights=[36, 22, 18, 10, 10, 4],
                    k=1,
                )[0]
                src = random.choice(normal_hosts)
                dst = "192.168.1.2" if proto == "DNS" else random.choice(servers)
                dport = (
                    53
                    if proto == "DNS"
                    else 443
                    if proto == "HTTPS"
                    else 80
                    if proto == "HTTP"
                    else None
                    if proto == "ICMP"
                    else random.choice([22, 443, 5432, 6379, 8080])
                )
                ev = {
                    "session_id": self.session_id,
                    "timestamp": datetime.now(timezone.utc).replace(tzinfo=None),
                    "src_ip": src,
                    "dst_ip": dst,
                    "src_port": random.randint(40000, 65000) if proto != "ICMP" else None,
                    "dst_port": dport,
                    "protocol": proto,
                    "packet_size": random.randint(68, 1420),
                    "tcp_flags": "PA" if proto in ("TCP", "HTTP", "HTTPS") else None,
                    "dns_query": random.choice(domains) if proto == "DNS" else None,
                    "dns_qtype": "A" if proto == "DNS" else None,
                    "http_method": "GET" if proto == "HTTP" else None,
                    "http_host": "portal.lab.local" if proto == "HTTP" else None,
                    "interface_name": interface_name,
                    "is_synthetic": True,
                }
                with self._lock:
                    self.packets_in_session += 1
                self._on_event(ev)

            # Periodic synthetic anomaly scenarios so analysts can observe detection pipeline in DEMO mode
            if tick % 18 == 0:
                scanner = "192.168.1.99"
                target = "192.168.1.10"
                for port in [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 8080]:
                    if self._stop_event.is_set():
                        break
                    ev = {
                        "session_id": self.session_id,
                        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None),
                        "src_ip": scanner,
                        "dst_ip": target,
                        "src_port": random.randint(50000, 62000),
                        "dst_port": port,
                        "protocol": "TCP",
                        "packet_size": 64,
                        "tcp_flags": "S",
                        "interface_name": interface_name,
                        "is_synthetic": True,
                    }
                    with self._lock:
                        self.packets_in_session += 1
                    self._on_event(ev)
            elif tick % 25 == 0:
                dns_src = "10.0.0.77"
                for idx in range(14):
                    if self._stop_event.is_set():
                        break
                    label = f"x{idx}k9m4q7z2p8r5v3t1w6b9n2c4h8j3f5"
                    ev = {
                        "session_id": self.session_id,
                        "timestamp": datetime.now(timezone.utc).replace(tzinfo=None),
                        "src_ip": dns_src,
                        "dst_ip": "192.168.1.2",
                        "src_port": random.randint(45000, 61000),
                        "dst_port": 53,
                        "protocol": "DNS",
                        "packet_size": 148,
                        "dns_query": f"{label}.telemetry-test.invalid",
                        "dns_qtype": "TXT",
                        "interface_name": interface_name,
                        "is_synthetic": True,
                    }
                    with self._lock:
                        self.packets_in_session += 1
                    self._on_event(ev)

            time.sleep(0.8)

    def stop(self) -> dict[str, Any]:
        """Stop active capture cleanly and wait briefly for thread termination."""
        with self._lock:
            was_running = self.is_running
            prev_session = self.session_id
            prev_mode = self.mode
            self._stop_event.set()
            thread = self._thread

        if thread and thread.is_alive():
            thread.join(timeout=2.5)

        with self._lock:
            self.is_running = False
            self.mode = "OFFLINE"
            packets = self.packets_in_session
            self._thread = None

        return {
            "was_running": was_running,
            "session_id": prev_session,
            "previous_mode": prev_mode,
            "packets_in_session": packets,
        }
