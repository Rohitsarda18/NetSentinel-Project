"""Authorized Web Application & API Passive Security Assessment Module.

Supports:
  1. Safe passive HTTP/TLS/header/cookie/API configuration checks against
     explicitly authorized targets only (no automated exploitation).
  2. Optional OWASP ZAP API passive/spider status integration when ZAP is running.
  3. Manual Burp Suite XML/JSON finding import for unified SOC tracking.
"""

from datetime import datetime, timezone
import json
import ssl
import socket
from typing import Any
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

import requests

from ..security.validators import is_web_target_authorized


def _check_tls_info(hostname: str, port: int = 443) -> dict[str, Any]:
    """Perform a safe TLS handshake check to inspect protocol version & cert expiry."""
    info: dict[str, Any] = {"available": False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                info = {
                    "available": True,
                    "tls_version": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                    "not_after": cert.get("notAfter") if cert else None,
                }
    except Exception as exc:
        info["error"] = str(exc)
    return info


def run_authorized_passive_assessment(
    target_url: str,
    authorized_web_targets: list[str],
    zap_api_url: str = "",
    zap_api_key: str = "",
    use_zap: bool = False,
) -> dict[str, Any]:
    """Execute safe passive security checks on an explicitly authorized web target."""
    ok, result_or_reason = is_web_target_authorized(target_url, authorized_web_targets)
    if not ok:
        raise PermissionError(result_or_reason)

    parsed = urlparse(target_url.strip())
    findings: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    # 1. Transport security check
    if parsed.scheme == "http":
        findings.append(
            {
                "title": "Unencrypted HTTP Transport Used",
                "target": target_url,
                "severity": "High",
                "evidence": f"Target scheme is 'http://' ({parsed.netloc}). Traffic is not encrypted in transit.",
                "owasp_category": "A02:2021 - Cryptographic Failures",
                "remediation": "Serve the application exclusively over HTTPS with TLS 1.2+ and redirect HTTP to HTTPS.",
                "source_tool": "NetSentinel-HTTP",
                "cwe_id": "CWE-319",
                "timestamp": now,
            }
        )
    else:
        tls_info = _check_tls_info(parsed.hostname or "", parsed.port or 443)
        if not tls_info.get("available"):
            findings.append(
                {
                    "title": "TLS Configuration Verification Warning",
                    "target": target_url,
                    "severity": "Medium",
                    "evidence": f"Unable to complete standard TLS verification: {tls_info.get('error', 'unknown')}",
                    "owasp_category": "A02:2021 - Cryptographic Failures",
                    "remediation": "Ensure valid CA-signed certificates and TLS 1.2/1.3 ciphers are configured.",
                    "source_tool": "NetSentinel-HTTP",
                    "cwe_id": "CWE-295",
                    "timestamp": now,
                }
            )
        elif tls_info.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(
                {
                    "title": f"Deprecated TLS Protocol Negotiated ({tls_info.get('tls_version')})",
                    "target": target_url,
                    "severity": "High",
                    "evidence": f"Server negotiated {tls_info.get('tls_version')} with cipher {tls_info.get('cipher')}.",
                    "owasp_category": "A02:2021 - Cryptographic Failures",
                    "remediation": "Disable TLS 1.0/1.1 and enable TLS 1.2 and TLS 1.3 only.",
                    "source_tool": "NetSentinel-HTTP",
                    "cwe_id": "CWE-326",
                    "timestamp": now,
                }
            )

    # 2. Safe HTTP HEAD/GET inspection
    resp = None
    http_status = None
    response_headers: dict[str, str] = {}
    try:
        resp = requests.get(target_url, timeout=6, allow_redirects=True, verify=True)
        http_status = resp.status_code
        response_headers = {k.lower(): v for k, v in resp.headers.items()}
    except requests.RequestException as exc:
        findings.append(
            {
                "title": "Target HTTP Endpoint Unreachable During Assessment",
                "target": target_url,
                "severity": "Info",
                "evidence": f"HTTP request failed safely: {exc}",
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "remediation": "Confirm the authorized application is running and reachable from the scanner host.",
                "source_tool": "NetSentinel-HTTP",
                "cwe_id": "N/A",
                "timestamp": now,
            }
        )

    if resp is not None:
        # Security Header Checks
        required_headers = [
            (
                "content-security-policy",
                "Missing Content-Security-Policy (CSP) Header",
                "Medium",
                "A05:2021 - Security Misconfiguration",
                "CWE-693",
                "Define a strict Content-Security-Policy header to mitigate XSS and unauthorized script execution.",
            ),
            (
                "x-content-type-options",
                "Missing X-Content-Type-Options Header",
                "Low",
                "A05:2021 - Security Misconfiguration",
                "CWE-16",
                "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
            ),
            (
                "x-frame-options",
                "Missing X-Frame-Options Clickjacking Protection",
                "Medium",
                "A05:2021 - Security Misconfiguration",
                "CWE-1021",
                "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' alongside CSP frame-ancestors.",
            ),
            (
                "referrer-policy",
                "Missing Referrer-Policy Header",
                "Low",
                "A05:2021 - Security Misconfiguration",
                "CWE-200",
                "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
            ),
        ]
        if parsed.scheme == "https":
            required_headers.append(
                (
                    "strict-transport-security",
                    "Missing Strict-Transport-Security (HSTS) Header",
                    "Medium",
                    "A02:2021 - Cryptographic Failures",
                    "CWE-319",
                    "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                )
            )

        for hdr_key, title, sev, owasp, cwe, rem in required_headers:
            if hdr_key not in response_headers:
                findings.append(
                    {
                        "title": title,
                        "target": target_url,
                        "severity": sev,
                        "evidence": f"HTTP {http_status} response omitted header '{hdr_key}'.",
                        "owasp_category": owasp,
                        "remediation": rem,
                        "source_tool": "NetSentinel-HTTP",
                        "cwe_id": cwe,
                        "timestamp": now,
                    }
                )

        # Server banner leakage check
        if "server" in response_headers or "x-powered-by" in response_headers:
            banner = response_headers.get("server") or response_headers.get("x-powered-by")
            findings.append(
                {
                    "title": "Technology Fingerprint Exposed in Response Headers",
                    "target": target_url,
                    "severity": "Info",
                    "evidence": f"Response disclosed header value: '{banner}'.",
                    "owasp_category": "A05:2021 - Security Misconfiguration",
                    "remediation": "Suppress or generalize Server and X-Powered-By response headers.",
                    "source_tool": "NetSentinel-HTTP",
                    "cwe_id": "CWE-200",
                    "timestamp": now,
                }
            )

        # CORS wildcard check
        acao = response_headers.get("access-control-allow-origin")
        if acao == "*":
            findings.append(
                {
                    "title": "Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                    "target": target_url,
                    "severity": "Medium",
                    "evidence": "Header 'Access-Control-Allow-Origin: *' observed on response.",
                    "owasp_category": "A01:2021 - Broken Access Control",
                    "remediation": "Restrict CORS Access-Control-Allow-Origin to explicit trusted origins.",
                    "source_tool": "NetSentinel-HTTP",
                    "cwe_id": "CWE-942",
                    "timestamp": now,
                }
            )

        # Cookie security attribute check (metadata only, never store cookie values)
        for cookie in resp.cookies:
            missing_attrs = []
            if not cookie.secure and parsed.scheme == "https":
                missing_attrs.append("Secure")
            if not cookie.has_nonstandard_attr("HttpOnly") and not cookie._rest.get("HttpOnly"):
                missing_attrs.append("HttpOnly")
            if not cookie.has_nonstandard_attr("SameSite") and not cookie._rest.get("SameSite"):
                missing_attrs.append("SameSite")
            if missing_attrs:
                findings.append(
                    {
                        "title": f"Cookie '{cookie.name}' Missing Security Attributes",
                        "target": target_url,
                        "severity": "Medium",
                        "evidence": f"Cookie '{cookie.name}' lacks attributes: {', '.join(missing_attrs)}.",
                        "owasp_category": "A07:2021 - Identification and Authentication Failures",
                        "remediation": "Set Secure, HttpOnly, and SameSite=Lax/Strict flags on session cookies.",
                        "source_tool": "NetSentinel-HTTP",
                        "cwe_id": "CWE-614",
                        "timestamp": now,
                    }
                )

        # Basic passive API security observation on /api/health or /api/auth/me if same host
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        try:
            unauth_probe = requests.get(f"{base_origin}/api/threats", timeout=3)
            if unauth_probe.status_code == 200:
                findings.append(
                    {
                        "title": "API Endpoint Accessible Without Authentication",
                        "target": f"{base_origin}/api/threats",
                        "severity": "High",
                        "evidence": "Unauthenticated GET /api/threats returned HTTP 200.",
                        "owasp_category": "A01:2021 - Broken Access Control",
                        "remediation": "Enforce JWT/session authentication and RBAC on all sensitive API endpoints.",
                        "source_tool": "NetSentinel-HTTP",
                        "cwe_id": "CWE-306",
                        "timestamp": now,
                    }
                )
            elif unauth_probe.status_code in (401, 403):
                findings.append(
                    {
                        "title": "API Authentication Enforcement Verified (/api/threats)",
                        "target": f"{base_origin}/api/threats",
                        "severity": "Info",
                        "evidence": f"Unauthenticated request properly rejected with HTTP {unauth_probe.status_code}.",
                        "owasp_category": "A01:2021 - Broken Access Control",
                        "remediation": "Maintain strict authentication enforcement and audit logging.",
                        "source_tool": "NetSentinel-HTTP",
                        "cwe_id": "N/A",
                        "timestamp": now,
                    }
                )
        except requests.RequestException:
            pass

    # 3. Optional OWASP ZAP API integration (safe passive alerts fetch if ZAP daemon is reachable)
    zap_status = {"attempted": use_zap, "connected": False}
    if use_zap and zap_api_url:
        try:
            params = {"baseurl": target_url}
            if zap_api_key:
                params["apikey"] = zap_api_key
            zap_resp = requests.get(
                f"{zap_api_url.rstrip('/')}/JSON/core/view/alerts/",
                params=params,
                timeout=4,
            )
            if zap_resp.ok:
                zap_status["connected"] = True
                zap_alerts = zap_resp.json().get("alerts", [])[:30]
                for za in zap_alerts:
                    risk = za.get("risk", "Informational")
                    sev_map = {
                        "High": "High",
                        "Medium": "Medium",
                        "Low": "Low",
                        "Informational": "Info",
                    }
                    findings.append(
                        {
                            "title": za.get("alert", "OWASP ZAP Finding"),
                            "target": za.get("url", target_url),
                            "severity": sev_map.get(risk, "Info"),
                            "evidence": (za.get("evidence") or za.get("description") or "")[:400],
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "remediation": (za.get("solution") or "Review OWASP ZAP guidance.")[:400],
                            "source_tool": "OWASP-ZAP",
                            "cwe_id": f"CWE-{za.get('cweid')}" if za.get("cweid") else None,
                            "timestamp": now,
                        }
                    )
        except requests.RequestException as exc:
            zap_status["error"] = str(exc)

    return {
        "target_url": target_url,
        "http_status": http_status,
        "zap_status": zap_status,
        "findings": findings,
    }


def parse_burp_findings(raw_content: str, content_format: str = "json") -> list[dict[str, Any]]:
    """Parse manual Burp Suite JSON or XML export into standardized AssessmentFindings."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    parsed_findings: list[dict[str, Any]] = []

    if content_format.lower() == "json":
        payload = json.loads(raw_content)
        items = payload if isinstance(payload, list) else payload.get("issues", payload.get("findings", []))
        for item in items:
            sev = str(item.get("severity", "Medium")).title()
            if sev not in ("Critical", "High", "Medium", "Low", "Info"):
                sev = "Info" if "info" in sev.lower() else "Medium"
            parsed_findings.append(
                {
                    "title": str(item.get("title") or item.get("name") or "Burp Suite Finding")[:200],
                    "target": str(item.get("target") or item.get("host") or item.get("url") or "Authorized App")[:255],
                    "severity": sev,
                    "evidence": str(item.get("evidence") or item.get("issueDetail") or "Manual Burp Suite import.")[:1000],
                    "owasp_category": str(item.get("owasp_category") or "A05:2021 - Security Misconfiguration"),
                    "remediation": str(item.get("remediation") or item.get("remediationDetail") or "Apply remediation per Burp report.")[:1000],
                    "source_tool": "Burp-Suite",
                    "cwe_id": item.get("cwe_id"),
                    "timestamp": now,
                }
            )
        return parsed_findings

    # XML Burp Issues export
    root = ET.fromstring(raw_content)
    for issue in root.findall(".//issue"):
        name = issue.findtext("name") or "Burp Suite Issue"
        host = issue.findtext("host") or ""
        path = issue.findtext("path") or ""
        sev = (issue.findtext("severity") or "Medium").title()
        if sev not in ("Critical", "High", "Medium", "Low", "Info"):
            sev = "Info" if "info" in sev.lower() else "Medium"
        detail = issue.findtext("issueDetail") or issue.findtext("issueBackground") or "Imported from Burp Suite XML."
        remediation = issue.findtext("remediationDetail") or issue.findtext("remediationBackground") or "Review and remediate finding."
        parsed_findings.append(
            {
                "title": name[:200],
                "target": f"{host}{path}"[:255] or "Authorized App",
                "severity": sev,
                "evidence": detail[:1000],
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "remediation": remediation[:1000],
                "source_tool": "Burp-Suite",
                "cwe_id": None,
                "timestamp": now,
            }
        )
    return parsed_findings
