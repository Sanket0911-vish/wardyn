"""
Wardyn - Email Service

Sends transactional emails via SMTP (Gmail, SendGrid, Mailgun, etc.).
Falls back to server-side logging when SMTP is not configured (dev mode).

Required env vars to enable real email sending:
  SMTP_HOST      - e.g. smtp.gmail.com
  SMTP_PORT      - e.g. 587 (STARTTLS) or 465 (SSL)
  SMTP_USER      - SMTP username / email
  SMTP_PASSWORD  - SMTP password or app password
  SMTP_FROM      - display address, e.g. "Wardyn <noreply@yourdomain.com>"
  SMTP_USE_TLS   - true (default) for STARTTLS on port 587
  SMTP_USE_SSL   - true for SSL on port 465 (set SMTP_USE_TLS=false)
  APP_URL        - public base URL, e.g. https://wardyn.yourdomain.com
  APP_NAME       - display name in emails (default: Wardyn)
"""

from __future__ import annotations

import os
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import aiosmtplib
from loguru import logger


# ── Config helpers (lazy — read from env at call time, never at import) ───


def _cfg() -> dict:
    """Return SMTP config read fresh from environment every call."""
    host = os.getenv("SMTP_HOST", "")
    user = os.getenv("SMTP_USER", "")
    name = os.getenv("APP_NAME", "Wardyn")
    return {
        "host": host,
        "port": int(os.getenv("SMTP_PORT", "587")),
        "user": user,
        "password": os.getenv("SMTP_PASSWORD", ""),
        "from": os.getenv("SMTP_FROM", "") or f"{name} <noreply@wardyn.local>",
        "use_tls": os.getenv("SMTP_USE_TLS", "true").lower() != "false",
        "use_ssl": os.getenv("SMTP_USE_SSL", "false").lower() == "true",
    }


def is_email_configured() -> bool:
    c = _cfg()
    return bool(c["host"] and c["user"] and c["password"])


# ── Shared HTML layout ─────────────────────────────────────────────

_HTML_WRAP = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>{subject}</title>
  <style>
    body {{ margin:0; padding:0; background:#f4f6f9; font-family:Arial,sans-serif; color:#333; }}
    .wrapper {{ max-width:580px; margin:40px auto; background:#fff;
                border-radius:8px; overflow:hidden;
                box-shadow:0 2px 10px rgba(0,0,0,.09); }}
    .header {{ background:linear-gradient(135deg,#1e293b 0%,#0f172a 50%,#1a1040 100%); padding:30px 40px; text-align:center; }}
    .header .logo {{ margin-bottom:16px; }}
    .header .logo svg {{ width:56px; height:56px; }}
    .header h1 {{ margin:0; color:#ffffff; font-size:24px; font-weight:800; letter-spacing:-0.3px; }}
    .header h1 span {{ background:linear-gradient(135deg,#60a5fa,#a78bfa); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }}
    .header p  {{ margin:8px 0 0; color:#94a3b8; font-size:12px; letter-spacing:0.5px; }}
    .body {{ padding:36px 40px; line-height:1.65; }}
    .body p {{ margin:0 0 16px; }}
    .btn-wrap {{ text-align:center; margin:28px 0; }}
    .btn {{ display:inline-block; background:linear-gradient(135deg,#3b82f6,#8b5cf6); color:#fff !important;
            text-decoration:none; padding:14px 36px; border-radius:8px;
            font-size:15px; font-weight:bold; letter-spacing:.4px; }}
    .divider {{ border:none; border-top:1px solid #eee; margin:24px 0; }}
    .meta-box {{ background:#f8f9fc; border:1px solid #e4e8f0; border-radius:6px;
                 padding:16px 20px; margin:20px 0; font-size:13px; color:#555; }}
    .meta-box .row {{ display:flex; justify-content:space-between;
                      padding:5px 0; border-bottom:1px solid #eee; }}
    .meta-box .row:last-child {{ border-bottom:none; }}
    .meta-box .label {{ color:#888; }}
    .meta-box .value {{ font-weight:bold; color:#333; text-align:right;
                        max-width:65%; word-break:break-all; }}
    .link-fallback {{ word-break:break-all; font-size:12px; color:#666;
                      background:#f9f9f9; border:1px solid #e0e0e0;
                      border-radius:4px; padding:10px 14px; margin:16px 0; }}
    .badge {{ display:inline-block; padding:2px 10px; border-radius:12px;
              font-size:12px; font-weight:bold; }}
    .badge-critical {{ background:#ffeaea; color:#c0392b; }}
    .badge-high     {{ background:#fff3e0; color:#e67e22; }}
    .badge-medium   {{ background:#fffde7; color:#f39c12; }}
    .badge-low      {{ background:#e8f5e9; color:#27ae60; }}
    .badge-info     {{ background:#e3f2fd; color:#2980b9; }}
    .footer {{ background:#f4f6f9; padding:18px 40px; text-align:center;
               font-size:11px; color:#aaa; border-top:1px solid #e8e8e8; }}
  </style>
</head>
<body>
  <div class="wrapper">
    <div class="header">
      <div class="logo">
        <svg viewBox="0 0 240 240" width="48" height="48" xmlns="http://www.w3.org/2000/svg">
          <polygon points="60,20 180,20 220,60 220,180 180,220 60,220 20,180 20,60" fill="#1E1147"/>
          <polygon points="68,34 172,34 206,68 206,172 172,206 68,206 34,172 34,68" fill="#5B3DE0"/>
          <polygon points="68,34 172,34 120,95" fill="#A78BFA"/>
          <circle cx="206" cy="68" r="6" fill="#A78BFA"/>
          <path d="M97,108 L97,86 Q97,54 120,54 Q143,54 143,86 L143,108" fill="none" stroke="#F3EEFF" stroke-width="17" stroke-linecap="round"/>
          <rect x="82" y="100" width="76" height="64" rx="12" fill="#F3EEFF"/>
          <path d="M90,108 L103,150 L120,124 L137,150 L150,108" fill="none" stroke="#5B3DE0" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <h1>Wardyn</h1>
      <p>AI-Powered Security Platform</p>
    </div>
    <div class="body">{body}</div>
    <div class="footer">
      &copy; {app_name} &nbsp;&middot;&nbsp; This is an automated message — please do not reply.
    </div>
  </div>
</body>
</html>"""


def _build_msg(subject: str, to: str, body_html: str, body_plain: str) -> MIMEMultipart:
    c = _cfg()
    app_name = os.getenv("APP_NAME", "Wardyn")
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = c["from"]
    msg["To"] = to
    msg.attach(MIMEText(body_plain, "plain"))
    msg.attach(
        MIMEText(
            _HTML_WRAP.format(subject=subject, app_name=app_name, body=body_html),
            "html",
        )
    )
    return msg


# ── Low-level send ─────────────────────────────────────────────────


async def _send(msg: MIMEMultipart, recipient: str) -> bool:
    c = _cfg()
    try:
        if c["use_ssl"]:
            await aiosmtplib.send(
                msg,
                hostname=c["host"],
                port=c["port"],
                username=c["user"],
                password=c["password"],
                use_tls=True,
            )
        else:
            await aiosmtplib.send(
                msg,
                hostname=c["host"],
                port=c["port"],
                username=c["user"],
                password=c["password"],
                start_tls=c["use_tls"],
            )
        logger.info(f"[email] Sent '{msg['Subject']}' → {recipient}")
        return True
    except aiosmtplib.SMTPException as exc:
        logger.error(f"[email] SMTP error → {recipient}: {exc}")
        return False
    except Exception as exc:
        logger.error(f"[email] Unexpected error → {recipient}: {exc}")
        return False


def _guard(recipient: str, label: str, fallback_log: str = "") -> bool:
    if not is_email_configured():
        logger.warning(
            f"[email] SMTP not configured — {label} NOT emailed to {recipient}."
            + (f" {fallback_log}" if fallback_log else "")
        )
        return False
    return True


# ── 1. Password reset ──────────────────────────────────────────────


async def send_password_reset_email(recipient_email: str, reset_url: str) -> bool:
    """
    Send a password-reset email.
    Returns True on success, False on failure / SMTP not configured.
    """
    if not _guard(recipient_email, "password reset link", f"Dev link: {reset_url}"):
        return False

    app_name = os.getenv("APP_NAME", "Wardyn")
    subject = f"Reset your {app_name} password"

    plain = (
        f"Hi,\n\n"
        f"You requested a password reset for your {app_name} account ({recipient_email}).\n\n"
        f"Use the link below to set a new password — it expires in 30 minutes:\n\n"
        f"{reset_url}\n\n"
        f"If you did not request this, you can safely ignore this email.\n\n"
        f"– The {app_name} Team\n"
    )

    html = (
        f"<p>Hi,</p>"
        f"<p>We received a request to reset the password for your <strong>{app_name}</strong> "
        f"account associated with <strong>{recipient_email}</strong>.</p>"
        f"<p>Click the button below to choose a new password. "
        f"This link is valid for <strong>30 minutes</strong>.</p>"
        f'<div class="btn-wrap"><a href="{reset_url}" class="btn">Reset my password</a></div>'
        f'<p style="font-size:13px;color:#888;">If the button doesn\'t work, copy and paste this URL:</p>'
        f'<div class="link-fallback">{reset_url}</div>'
        f'<hr class="divider"/>'
        f'<p style="font-size:12px;color:#aaa;">'
        f"If you didn't request a password reset, please ignore this email — "
        f"your password will remain unchanged.</p>"
    )

    return await _send(
        _build_msg(subject, recipient_email, html, plain), recipient_email
    )


# ── 2. Welcome / registration ──────────────────────────────────────


async def send_welcome_email(recipient_email: str, display_name: str) -> bool:
    """
    Send a welcome email after successful registration.
    Returns True on success, False on failure / SMTP not configured.
    """
    if not _guard(recipient_email, "welcome email"):
        return False

    app_name = os.getenv("APP_NAME", "Wardyn")
    app_url = os.getenv("APP_URL", "http://localhost:8000").rstrip("/")
    name = display_name or "there"
    subject = f"Welcome to {app_name}!"

    dashboard_url = f"{app_url}/ui"

    plain = (
        f"Hi {name},\n\n"
        f"Welcome to {app_name} — your AI-powered web application security platform.\n\n"
        f"Your account is ready. Go to your dashboard:\n"
        f"  {dashboard_url}\n\n"
        f"Stay secure,\n"
        f"The {app_name} Team\n"
    )

    html = (
        f"<p>Hi <strong>{name}</strong>,</p>"
        f"<p>Welcome to <strong>{app_name}</strong> — your AI-powered web application "
        f"vulnerability and penetration testing platform.</p>"
        f"<p>Your account is all set up and ready to go.</p>"
        f'<div class="btn-wrap"><a href="{dashboard_url}" class="btn">Go to Dashboard</a></div>'
        f'<hr class="divider"/>'
        f'<p style="font-size:12px;color:#aaa;">'
        f"Only scan systems you own or have explicit written authorization to test.</p>"
    )

    return await _send(
        _build_msg(subject, recipient_email, html, plain), recipient_email
    )


# ── 3. Scan complete notification ─────────────────────────────────


async def send_scan_complete_email(
    recipient_email: str,
    scan_id: str,
    target_url: str,
    status: str,
    severity_summary: dict,
    total_vulns: int,
    ai_risk_rating: str = "",
    scan_duration_secs: float = 0,
) -> bool:
    """
    Notify the user when their scan finishes (or fails).
    Returns True on success, False on failure / SMTP not configured.
    """
    if not _guard(recipient_email, "scan complete notification"):
        return False

    app_name = os.getenv("APP_NAME", "Wardyn")
    app_url = os.getenv("APP_URL", "http://localhost:8000").rstrip("/")
    report_url = f"{app_url}/ui?scan={scan_id}"

    subject = (
        f"[{app_name}] Scan complete — {target_url}"
        if status != "failed"
        else f"[{app_name}] Scan failed — {target_url}"
    )

    def _badge(level: str, count: int) -> str:
        return (
            f'<span class="badge badge-{level}">{level.upper()}: {count}</span>&nbsp;'
        )

    severity_html = (
        "".join(
            _badge(k, severity_summary.get(k, 0))
            for k in ("critical", "high", "medium", "low", "info")
            if severity_summary.get(k, 0) > 0
        )
        or "<em style='color:#aaa;'>No vulnerabilities found</em>"
    )

    duration_str = ""
    if scan_duration_secs > 0:
        m, s = divmod(int(scan_duration_secs), 60)
        duration_str = f"{m}m {s}s" if m else f"{s}s"

    plain = (
        f"Your {app_name} scan has finished.\n\n"
        f"Target   : {target_url}\n"
        f"Status   : {status.upper()}\n"
        f"Vulns    : {total_vulns}\n"
        + (f"Risk     : {ai_risk_rating}\n" if ai_risk_rating else "")
        + (f"Duration : {duration_str}\n" if duration_str else "")
        + f"\nSeverity breakdown:\n"
        f"  Critical : {severity_summary.get('critical', 0)}\n"
        f"  High     : {severity_summary.get('high', 0)}\n"
        f"  Medium   : {severity_summary.get('medium', 0)}\n"
        f"  Low      : {severity_summary.get('low', 0)}\n"
        f"  Info     : {severity_summary.get('info', 0)}\n\n"
        f"View full report: {report_url}\n\n"
        f"– The {app_name} Team\n"
    )

    status_color = "#27ae60" if status != "failed" else "#c0392b"

    risk_row = (
        f'<div class="row"><span class="label">AI risk rating</span>'
        f'<span class="value">{ai_risk_rating}</span></div>'
        if ai_risk_rating
        else ""
    )
    duration_row = (
        f'<div class="row"><span class="label">Duration</span>'
        f'<span class="value">{duration_str}</span></div>'
        if duration_str
        else ""
    )

    html = (
        f"<p>Your <strong>{app_name}</strong> scan has finished.</p>"
        f'<div class="meta-box">'
        f'  <div class="row"><span class="label">Target</span>'
        f'    <span class="value">{target_url}</span></div>'
        f'  <div class="row"><span class="label">Status</span>'
        f'    <span class="value" style="color:{status_color};">{status.upper()}</span></div>'
        f'  <div class="row"><span class="label">Total vulnerabilities</span>'
        f'    <span class="value">{total_vulns}</span></div>'
        + risk_row
        + duration_row
        + f'  <div class="row"><span class="label">Scan ID</span>'
        f'    <span class="value" style="font-family:monospace;font-size:12px;">{scan_id}</span></div>'
        f"</div>"
        f"<p><strong>Severity breakdown:</strong><br/><br/>{severity_html}</p>"
        f'<div class="btn-wrap"><a href="{report_url}" class="btn">View Full Report</a></div>'
    )

    return await _send(
        _build_msg(subject, recipient_email, html, plain), recipient_email
    )


# ── 4. Admin SMTP test ─────────────────────────────────────────────


async def send_test_email(recipient_email: str) -> bool:
    """Send a test email to verify SMTP config is working. Admin use only."""
    if not is_email_configured():
        logger.warning("[email] SMTP not configured — cannot send test email.")
        return False

    app_name = os.getenv("APP_NAME", "Wardyn")
    app_url = os.getenv("APP_URL", "http://localhost:8000").rstrip("/")
    c = _cfg()
    tls_mode = "SSL" if c["use_ssl"] else ("STARTTLS" if c["use_tls"] else "none")
    subject = f"[{app_name}] SMTP test — configuration verified"

    plain = (
        f"This is a test email from {app_name}.\n\n"
        f"If you received this, your SMTP configuration is working correctly.\n\n"
        f"SMTP host : {c['host']}:{c['port']}\n"
        f"From      : {c['from']}\n"
        f"TLS mode  : {tls_mode}\n\n"
        f"– The {app_name} Team\n"
    )

    html = (
        f"<p>This is a test email from <strong>{app_name}</strong>.</p>"
        f"<p>If you received this, your SMTP configuration is working correctly.</p>"
        f'<div class="meta-box">'
        f'  <div class="row"><span class="label">SMTP host</span>'
        f'    <span class="value">{c["host"]}:{c["port"]}</span></div>'
        f'  <div class="row"><span class="label">From address</span>'
        f'    <span class="value">{c["from"]}</span></div>'
        f'  <div class="row"><span class="label">TLS mode</span>'
        f'    <span class="value">{tls_mode}</span></div>'
        f"</div>"
        f'<div class="btn-wrap"><a href="{app_url}" class="btn">Open {app_name}</a></div>'
    )

    return await _send(
        _build_msg(subject, recipient_email, html, plain), recipient_email
    )
