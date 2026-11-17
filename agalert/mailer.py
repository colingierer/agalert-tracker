"""AgentMail delivery. The API key is read from the environment (loaded from
.env locally); it is never printed, logged, or written to disk."""
from __future__ import annotations

import base64
import os


class RecipientBlocked(Exception):
    pass


def check_recipients(recipients: list[str], blocked_domains: list[str]) -> list[str]:
    """Refuse the whole send if any recipient is on a blocked domain
    (exact domain or any subdomain)."""
    bad = []
    for addr in recipients:
        domain = addr.rsplit("@", 1)[-1].strip().lower()
        if any(domain == b.lower() or domain.endswith("." + b.lower()) for b in blocked_domains):
            bad.append(addr)
    if bad:
        raise RecipientBlocked(f"Refusing to send: blocked recipient domain(s) in list ({len(bad)} address(es))")
    if not recipients:
        raise RecipientBlocked("Refusing to send: recipient list is empty")
    return recipients


def send_summary(email_cfg: dict, subject: str, body: str, pdf: bytes, filename: str, idempotency_key: str) -> str:
    from agentmail import AgentMail

    recipients = check_recipients(list(email_cfg["recipients"]), email_cfg.get("blocked_domains", []))
    api_key = os.environ.get("AGENTMAIL_API_KEY")
    if not api_key:
        raise RuntimeError("AGENTMAIL_API_KEY is not set")
    client = AgentMail(api_key=api_key)
    resp = client.inboxes.messages.send(
        email_cfg["sender_inbox"],
        to=recipients,
        subject=subject,
        text=body,
        attachments=[{
            "content": base64.b64encode(pdf).decode("ascii"),
            "filename": filename,
            "content_type": "application/pdf",
        }],
        idempotency_key=idempotency_key,
    )
    return getattr(resp, "message_id", "") or "sent"
