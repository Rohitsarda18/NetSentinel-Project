"""ReportLab PDF Security Report Generator for NetSentinel."""

from collections import Counter
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_security_pdf(
    output_path: str,
    report_uid: str,
    generated_by: str,
    mode_scope: str,
    period_hours: int,
    summary_stats: dict[str, Any],
    top_suspicious_ips: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> int:
    """Generate an enterprise PDF cybersecurity report and return file size in bytes."""
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=LETTER,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.6 * inch,
        title=f"NetSentinel Security Report {report_uid}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NSTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "NSSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "NSSection",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1D4ED8"),
        spaceBefore=14,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "NSBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )

    story = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Header / Branding
    story.append(Paragraph("NETSENTINEL — CYBER THREAT & NETWORK INTELLIGENCE REPORT", title_style))
    story.append(
        Paragraph(
            f"Report ID: <b>{report_uid}</b> &nbsp;|&nbsp; Generated: <b>{now_str}</b> &nbsp;|&nbsp; "
            f"Analyst: <b>{generated_by}</b> &nbsp;|&nbsp; Scope: <b>{mode_scope}</b> &nbsp;|&nbsp; "
            f"Window: <b>Last {period_hours}h</b>",
            subtitle_style,
        )
    )

    # Executive Summary Metrics Table
    story.append(Paragraph("1. Executive Telemetry Summary", section_style))
    kpi_rows = [
        ["Metric", "Value", "Metric", "Value"],
        [
            "Total Packets Analyzed",
            str(summary_stats.get("total_packets", 0)),
            "Total Threat Alerts",
            str(summary_stats.get("total_alerts", 0)),
        ],
        [
            "Unique Source IPs",
            str(summary_stats.get("unique_src_ips", 0)),
            "Correlated Incidents",
            str(summary_stats.get("total_incidents", 0)),
        ],
        [
            "Total DNS Requests",
            str(summary_stats.get("total_dns_requests", 0)),
            "Critical Incidents",
            str(summary_stats.get("critical_incidents", 0)),
        ],
        [
            "Anomalous ML Windows",
            str(summary_stats.get("anomalous_events", 0)),
            "Monitoring Mode Note",
            mode_scope,
        ],
    ]
    kpi_table = Table(kpi_rows, colWidths=[1.8 * inch, 1.4 * inch, 1.8 * inch, 1.9 * inch])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#F8FAFC"), colors.white]),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(kpi_table)

    # Severity & Detection Category Breakdown
    story.append(Paragraph("2. Severity & Detection Category Distribution", section_style))
    sev_counts = Counter(a.get("severity", "Low") for a in alerts)
    cat_counts = Counter(a.get("category", "UNKNOWN") for a in alerts)

    dist_rows = [["Severity Band", "Alert Count", "Detection Category", "Alert Count"]]
    sev_order = ["Critical", "High", "Medium", "Low"]
    cats = list(cat_counts.items()) or [("None Recorded", 0)]
    max_len = max(len(sev_order), len(cats))
    for idx in range(max_len):
        s_name = sev_order[idx] if idx < len(sev_order) else ""
        s_val = str(sev_counts.get(s_name, 0)) if s_name else ""
        c_name = cats[idx][0] if idx < len(cats) else ""
        c_val = str(cats[idx][1]) if idx < len(cats) else ""
        dist_rows.append([s_name, s_val, c_name, c_val])

    dist_table = Table(dist_rows, colWidths=[1.7 * inch, 1.2 * inch, 2.5 * inch, 1.5 * inch])
    dist_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(dist_table)

    # Suspicious IP Summary
    story.append(Paragraph("3. Suspicious Source IP Summary", section_style))
    if top_suspicious_ips:
        ip_rows = [["Source IP", "Alerts", "Max Risk Score", "Categories"]]
        for item in top_suspicious_ips[:10]:
            ip_rows.append(
                [
                    item.get("src_ip", "-"),
                    str(item.get("alert_count", 0)),
                    str(item.get("max_risk_score", 0)),
                    ", ".join(item.get("categories", []))[:45],
                ]
            )
        ip_table = Table(ip_rows, colWidths=[1.6 * inch, 0.9 * inch, 1.2 * inch, 3.2 * inch])
        ip_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ip_table)
    else:
        story.append(Paragraph("No suspicious source IPs recorded in the selected monitoring window.", body_style))

    # Incident Details & Timeline
    story.append(Paragraph("4. Correlated Security Incidents", section_style))
    if incidents:
        inc_rows = [["Incident ID", "Title", "Severity", "Status", "Risk", "Source IP"]]
        for inc in incidents[:15]:
            inc_rows.append(
                [
                    inc.get("incident_uid", "-"),
                    (inc.get("title", "-")[:38] + "...") if len(inc.get("title", "")) > 40 else inc.get("title", "-"),
                    inc.get("severity", "-"),
                    inc.get("status", "-"),
                    str(inc.get("risk_score", 0)),
                    inc.get("src_ip", "-"),
                ]
            )
        inc_table = Table(
            inc_rows, colWidths=[1.1 * inch, 2.3 * inch, 0.8 * inch, 0.95 * inch, 0.55 * inch, 1.2 * inch]
        )
        inc_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(inc_table)
    else:
        story.append(Paragraph("No correlated incidents recorded in the selected window.", body_style))

    # Defensive Recommendations
    story.append(Paragraph("5. SOC Recommendations & Next Steps", section_style))
    recs = [
        "1. Triage all Critical and High severity incidents in the Incident Center and document analyst findings.",
        "2. Verify any recurring port-scan or connection-flood source IPs against authorized asset inventories.",
        "3. Corroborate Isolation Forest ML anomalies with rule-based telemetry before escalating as confirmed attacks.",
        "4. Remediate missing HTTP security headers or weak transport settings identified in Security Assessment.",
        "5. Review Audit Logs periodically and rotate administrative credentials according to policy.",
    ]
    for rec in recs:
        story.append(Paragraph(rec, body_style))
        story.append(Spacer(1, 3))

    doc.build(story)
    return os.path.getsize(output_path)
