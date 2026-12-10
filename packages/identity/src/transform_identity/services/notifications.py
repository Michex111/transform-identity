"""Transactional notification content (email + SMS).

Copy and markup live here, separate from the transport adapters, so every
backend (console, SMTP, Resend) renders the same message and the text can be
asserted on without a transport or network. Both email templates include a
hand-written plain-text alternative that carries the raw link, because an
HTML-only message is a spam signal and a text-mode client cannot follow a
button.
"""

# ruff: noqa: E501 - the shell is literal email markup; wrapping it would change it.

from __future__ import annotations

import html
from urllib.parse import quote, urlsplit

from transform_identity.ports import EmailMessage, SmsMessage

#: A single GSM-7 segment. Concatenated SMS is billed per segment and can
#: arrive out of order, which for a verification code means the user sees a
#: truncated message.
MAX_SMS_SEGMENT_CHARS = 160

_BG = "#F4F5F7"
_CARD = "#FFFFFF"
_HEADER_BG = "#121417"
_HEADER_TEXT = "#ECEEF1"
_TEXT = "#1B1E23"
_MUTED = "#6B7280"
_BORDER = "#E5E7EB"
_PRIMARY = "#5A6BFF"
_TINT = "#EEF0FF"

_FONT_STACK = (
    "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif"
)


def build_verification_url(app_base_url: str, token: str) -> str:
    """The SPA link that carries the verification token.

    ``quote(..., safe="")`` percent-encodes every reserved character so a client
    that re-encodes or normalises the URL cannot mangle the credential.
    """
    base = app_base_url.rstrip("/")
    return f"{base}/verify-email?token={quote(token, safe='')}"


def build_password_reset_url(app_base_url: str, token: str) -> str:
    base = app_base_url.rstrip("/")
    return f"{base}/reset-password?token={quote(token, safe='')}"


def _format_duration(minutes: int) -> str:
    if minutes >= 60 and minutes % 60 == 0:
        hours = minutes // 60
        return f"{hours} hour" + ("" if hours == 1 else "s")
    return f"{minutes} minute" + ("" if minutes == 1 else "s")


def _render_shell(
    *,
    title: str,
    preheader: str,
    heading: str,
    greeting: str,
    body: str,
    cta_label: str,
    cta_url: str,
    expiry_line: str,
    security_note: str,
    brand: str,
    host: str,
) -> str:
    safe_url = html.escape(cta_url, quote=True)
    display_url = html.escape(cta_url)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
</head>
<body style="margin:0;padding:0;background-color:{_BG};">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">{html.escape(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{_BG};">
  <tr>
    <td align="center" style="padding:32px 16px;">
      <table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;background-color:{_CARD};border:1px solid {_BORDER};border-radius:14px;overflow:hidden;font-family:{_FONT_STACK};">
        <tr>
          <td style="background-color:{_HEADER_BG};padding:22px 32px;font-size:17px;font-weight:700;color:{_HEADER_TEXT};">
            {brand}
          </td>
        </tr>
        <tr><td style="height:3px;background-color:{_PRIMARY};font-size:0;line-height:0;">&nbsp;</td></tr>
        <tr>
          <td style="padding:36px 32px 8px 32px;">
            <h1 style="margin:0 0 14px 0;font-size:23px;line-height:1.3;color:{_TEXT};">{html.escape(heading)}</h1>
            <p style="margin:0 0 16px 0;font-size:15px;line-height:1.6;color:{_TEXT};">{html.escape(greeting)}</p>
            <p style="margin:0 0 16px 0;font-size:15px;line-height:1.6;color:{_TEXT};">{body}</p>
          </td>
        </tr>
        <tr>
          <td style="padding:0 32px 8px 32px;">
            <a href="{safe_url}" style="display:inline-block;padding:14px 30px;font-size:15px;font-weight:600;color:#FFFFFF;background-color:{_PRIMARY};text-decoration:none;border-radius:10px;">{html.escape(cta_label)}</a>
          </td>
        </tr>
        <tr>
          <td style="padding:20px 32px 0 32px;">
            <p style="margin:0 0 14px 0;font-size:13px;line-height:1.6;color:{_MUTED};">{html.escape(expiry_line)}</p>
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{_TINT};border-radius:10px;">
              <tr>
                <td style="padding:14px 16px;word-break:break-all;">
                  <a href="{safe_url}" style="font-size:12px;color:#3A43B8;">{display_url}</a>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:24px 32px 32px 32px;border-top:1px solid {_BORDER};">
            <p style="margin:0 0 12px 0;font-size:13px;line-height:1.6;color:{_MUTED};">{html.escape(security_note)}</p>
            <p style="margin:0;font-size:12px;line-height:1.6;color:{_MUTED};">
              This is an automated message from {brand} and cannot receive replies.<br>{host}
            </p>
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>
"""


def build_verification_email(
    *,
    to: str,
    username: str,
    verification_url: str,
    ttl_hours: int,
    app_base_url: str,
    from_name: str = "Transform",
) -> EmailMessage:
    brand = html.escape(from_name)
    host = html.escape(urlsplit(app_base_url).netloc or app_base_url)
    hours = f"{ttl_hours} hour" + ("" if ttl_hours == 1 else "s")

    html_body = _render_shell(
        title="Verify your email address",
        preheader=f"Confirm your address to activate your {from_name} account.",
        heading="Confirm your email address",
        greeting=f"Hi {username},",
        body=(
            f"Thanks for signing up. Click the button below to activate your {brand} "
            "account and start converting files."
        ),
        cta_label="Activate my account",
        cta_url=verification_url,
        expiry_line=(
            f"This link is valid for {hours}. If the button does not work, copy and "
            "paste the address below into your browser."
        ),
        security_note=(
            f"If you did not create a {brand} account you can safely ignore this email "
            "- no account will be activated."
        ),
        brand=brand,
        host=host,
    )

    text_body = f"""{from_name}

Confirm your email address

Hi {username},

Thanks for signing up. Open the link below to activate your {from_name} account:

{verification_url}

This link is valid for {hours}.

If you did not create a {from_name} account you can safely ignore this email -
no account will be activated.

This is an automated message from {from_name} and cannot receive replies.
{app_base_url}
"""

    return EmailMessage(
        to=to,
        subject=f"Verify your email address to activate your {from_name} account",
        text=text_body,
        html=html_body,
    )


def build_password_reset_email(
    *,
    to: str,
    username: str,
    reset_url: str,
    ttl_minutes: int,
    app_base_url: str,
    from_name: str = "Transform",
) -> EmailMessage:
    brand = html.escape(from_name)
    host = html.escape(urlsplit(app_base_url).netloc or app_base_url)
    duration = _format_duration(ttl_minutes)

    html_body = _render_shell(
        title="Reset your password",
        preheader=f"Reset your password. This link is valid for {duration}.",
        heading="Reset your password",
        greeting=f"Hi {username},",
        body=(
            f"We received a request to reset the password for your {brand} account. "
            "Click the button below to choose a new one."
        ),
        cta_label="Choose a new password",
        cta_url=reset_url,
        expiry_line=(
            f"This link is valid for {duration}. If the button does not work, copy and "
            "paste the address below into your browser."
        ),
        security_note=(
            "If you did not request a password reset you can safely ignore this email - "
            "your password will not change."
        ),
        brand=brand,
        host=host,
    )

    text_body = f"""{from_name}

Reset your password

Hi {username},

We received a request to reset the password for your {from_name} account. Open the
link below to choose a new one:

{reset_url}

This link is valid for {duration}.

If you did not request a password reset you can safely ignore this email - your
password will not change.

This is an automated message from {from_name} and cannot receive replies.
{app_base_url}
"""

    return EmailMessage(
        to=to,
        subject=f"Reset your {from_name} password",
        text=text_body,
        html=html_body,
    )


def build_phone_verification_sms(
    *,
    to: str,
    code: str,
    ttl_minutes: int,
    app_name: str = "Transform",
) -> SmsMessage:
    minutes = f"{ttl_minutes} minute" + ("" if ttl_minutes == 1 else "s")
    body = (
        f"{app_name}: your verification code is {code}. "
        f"It expires in {minutes}. Never share this code."
    )
    if len(body) > MAX_SMS_SEGMENT_CHARS:
        raise ValueError(
            f"phone-verification SMS is {len(body)} characters, over the "
            f"{MAX_SMS_SEGMENT_CHARS}-character single-segment limit."
        )
    return SmsMessage(to=to, body=body)
