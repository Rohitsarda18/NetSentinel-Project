"""SMTP Email Delivery & HTML Template Renderer for NetSentinel Password Recovery."""

from email.message import EmailMessage
from html import escape
import logging
import smtplib
from typing import Mapping

logger = logging.getLogger("netsentinel.email")


def is_smtp_configured(config: Mapping) -> bool:
    """Return True when SMTP host and sender address are configured."""
    host = str(config.get("SMTP_HOST") or "").strip()
    sender = str(config.get("SMTP_FROM_EMAIL") or "").strip()
    return bool(host and sender)


def render_password_reset_email(
    recipient_name: str,
    reset_url: str,
    expiry_minutes: int = 15,
) -> tuple[str, str]:
    """Render NetSentinel-branded HTML and plain-text password reset email bodies."""
    safe_name = escape(recipient_name or "SOC Operator")
    safe_url = escape(reset_url, quote=True)

    text_body = (
        f"NetSentinel SOC — Password Reset Request\n\n"
        f"Hello {recipient_name or 'SOC Operator'},\n\n"
        f"We received a request to reset the password for your NetSentinel SOC account.\n"
        f"Use the secure link below to set a new password (valid for {expiry_minutes} minutes, single-use):\n\n"
        f"{reset_url}\n\n"
        f"SECURITY WARNING: If you did not request a password reset, ignore this email and notify "
        f"your SOC Administrator immediately. Your current password remains unchanged.\n"
    )

    html_body = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>NetSentinel SOC — Password Reset</title>
  </head>
  <body style="margin:0;padding:0;background-color:#040814;font-family:Inter,Segoe UI,Roboto,Arial,sans-serif;color:#e2e8f0;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#040814;padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background-color:#0a1326;border:1px solid #1e3a5f;border-radius:14px;overflow:hidden;">
            <tr>
              <td style="height:4px;background:linear-gradient(90deg,#2563eb,#06b6d4);"></td>
            </tr>
            <tr>
              <td style="padding:28px 32px 18px 32px;border-bottom:1px solid #172542;">
                <div style="font-size:18px;font-weight:700;letter-spacing:0.4px;color:#ffffff;">
                  NetSentinel <span style="color:#38bdf8;">SOC</span>
                </div>
                <div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1.4px;color:#60a5fa;margin-top:4px;">
                  Cyber Threat Detection &amp; Network Intelligence
                </div>
              </td>
            </tr>
            <tr>
              <td style="padding:28px 32px;">
                <h1 style="margin:0 0 12px 0;font-size:20px;font-weight:700;color:#f8fafc;">
                  Password Reset Request
                </h1>
                <p style="margin:0 0 16px 0;font-size:14px;line-height:1.6;color:#cbd5e1;">
                  Hello <strong>{safe_name}</strong>,
                </p>
                <p style="margin:0 0 22px 0;font-size:14px;line-height:1.6;color:#cbd5e1;">
                  We received a request to reset the password for your NetSentinel SOC account. Click the secure button below to configure a new password.
                </p>
                <table role="presentation" cellspacing="0" cellpadding="0" style="margin:0 0 22px 0;">
                  <tr>
                    <td style="border-radius:8px;background:linear-gradient(90deg,#2563eb,#0284c7);">
                      <a href="{safe_url}" target="_blank" rel="noopener noreferrer"
                         style="display:inline-block;padding:12px 26px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:8px;">
                        Reset SOC Password
                      </a>
                    </td>
                  </tr>
                </table>
                <p style="margin:0 0 18px 0;font-size:12px;line-height:1.5;color:#94a3b8;">
                  This recovery link is valid for <strong>{expiry_minutes} minutes</strong> and can only be used <strong>once</strong>.
                  If the button does not work, copy and paste this URL into your browser:<br />
                  <span style="color:#38bdf8;word-break:break-all;">{safe_url}</span>
                </p>
                <div style="padding:14px 16px;background-color:#1c1917;border:1px solid #78350f;border-radius:8px;font-size:12px;line-height:1.5;color:#fcd34d;">
                  <strong>Security Warning:</strong> If you did not request a password reset, do not click the link. Ignore this message and report the event to your SOC Administrator immediately.
                </div>
              </td>
            </tr>
            <tr>
              <td style="padding:18px 32px;background-color:#060c1a;border-top:1px solid #172542;font-size:11px;color:#64748b;">
                NetSentinel Security Operations Center &bull; Automated Security Notification &bull; Do not reply to this message.
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>"""
    return html_body, text_body


def send_password_reset_email(
    config: Mapping,
    recipient_email: str,
    recipient_name: str,
    reset_url: str,
    expiry_minutes: int = 15,
) -> tuple[bool, str]:
    """Send password reset email via configured SMTP server.

    Never logs tokens, reset URLs, or SMTP passwords.
    """
    if not is_smtp_configured(config):
        return (
            False,
            "SMTP email delivery is not configured. Set SMTP_HOST and SMTP_* environment variables.",
        )

    host = str(config["SMTP_HOST"]).strip()
    port = int(config.get("SMTP_PORT", 587))
    username = str(config.get("SMTP_USERNAME") or "").strip()
    password = str(config.get("SMTP_PASSWORD") or "")
    use_tls = bool(config.get("SMTP_USE_TLS", True))
    use_ssl = bool(config.get("SMTP_USE_SSL", False))
    from_email = str(config.get("SMTP_FROM_EMAIL") or "noreply@netsentinel.local").strip()
    from_name = str(config.get("SMTP_FROM_NAME") or "NetSentinel SOC Security").strip()

    html_body, text_body = render_password_reset_email(
        recipient_name=recipient_name,
        reset_url=reset_url,
        expiry_minutes=expiry_minutes,
    )

    msg = EmailMessage()
    msg["Subject"] = "NetSentinel SOC — Password Reset Request"
    msg["From"] = f"{from_name} <{from_email}>"
    msg["To"] = recipient_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=10) as server:
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                if use_tls:
                    server.starttls()
                    server.ehlo()
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
        return True, "Password reset email dispatched."
    except Exception as exc:
        logger.error("SMTP delivery failed for password reset request: %s", type(exc).__name__)
        return False, "Failed to deliver password reset email via SMTP."
