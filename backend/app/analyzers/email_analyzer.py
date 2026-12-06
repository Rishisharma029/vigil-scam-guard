from __future__ import annotations

import email
import email.policy
import email.utils
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.analyzers.url_analyzer import OFFICIAL_BRAND_DOMAINS, split_domain_parts
from app.ml.features import KNOWN_BRANDS, extract_urls
from app.schemas import EmailForensicReport, RiskSignal

RISKY_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".scr", ".js", ".jse", ".vbs", ".vbe",
    ".ps1", ".iso", ".img", ".lnk", ".hta", ".html", ".htm", ".xlsm", ".docm",
}

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "proton.me", "protonmail.com", "icloud.com", "mail.com", "yandex.com", "gmx.com",
}


def looks_like_raw_email(text: str) -> bool:
    head = "\n".join((text or "").splitlines()[:20])
    header_hits = sum(
        1
        for pat in (
            r"^From:\s",
            r"^To:\s",
            r"^Subject:\s",
            r"^Reply-To:\s",
            r"^Return-Path:\s",
            r"^Received:\s",
            r"^Authentication-Results:\s",
            r"^MIME-Version:\s",
        )
        if re.search(pat, head, re.IGNORECASE | re.MULTILINE)
    )
    return header_hits >= 2


def _extract_auth_status(auth_header: str, mechanism: str) -> str:
    m = re.search(rf"\b{mechanism}=([a-zA-Z]+)", auth_header or "", re.IGNORECASE)
    return m.group(1).lower() if m else "unknown"


def parse_and_analyze_email(
    raw_or_body: str,
    subject_override: str | None = None,
    sender_override: str | None = None,
) -> tuple[EmailForensicReport, str, list[str], list[RiskSignal]]:
    """Parses RFC-822 emails or structured email fields and surfaces header/HTML spoofing."""
    is_raw = looks_like_raw_email(raw_or_body)
    signals: list[RiskSignal] = []
    mismatched_links: list[dict[str, str]] = []
    risky_attachments: list[str] = []
    extracted_urls: list[str] = []

    from_display = ""
    from_addr = ""
    reply_to_addr = None
    return_path_addr = None
    subject = subject_override or ""
    spf_status = "unknown"
    dkim_status = "unknown"
    dmarc_status = "unknown"
    received_hops = 0
    body_parts: list[str] = []
    html_bodies: list[str] = []

    if is_raw:
        msg = email.message_from_string(raw_or_body, policy=email.policy.default)
        from_display, from_addr = email.utils.parseaddr(str(msg.get("From", "")))
        _, r_to = email.utils.parseaddr(str(msg.get("Reply-To", "")))
        reply_to_addr = r_to or None
        _, ret_path = email.utils.parseaddr(str(msg.get("Return-Path", "")))
        return_path_addr = ret_path or None
        subject = str(msg.get("Subject", "") or subject)
        received_hops = len(msg.get_all("Received") or [])

        auth_headers = " ; ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
        if not auth_headers:
            auth_headers = str(msg.get("Received-SPF", ""))
        spf_status = _extract_auth_status(auth_headers, "spf")
        dkim_status = _extract_auth_status(auth_headers, "dkim")
        dmarc_status = _extract_auth_status(auth_headers, "dmarc")

        if msg.is_multipart():
            for part in msg.walk():
                filename = part.get_filename()
                if filename:
                    lower_fn = filename.lower()
                    if any(lower_fn.endswith(ext) for ext in RISKY_EXTENSIONS) or lower_fn.count(".") >= 2 and lower_fn.endswith((".zip", ".rar")):
                        risky_attachments.append(filename)
                    continue
                ctype = part.get_content_type()
                try:
                    payload = part.get_content()
                except Exception:
                    payload = ""
                if not isinstance(payload, str):
                    continue
                if ctype == "text/plain":
                    body_parts.append(payload)
                elif ctype == "text/html":
                    html_bodies.append(payload)
        else:
            ctype = msg.get_content_type()
            try:
                payload = msg.get_content()
            except Exception:
                payload = raw_or_body
            if isinstance(payload, str):
                if ctype == "text/html":
                    html_bodies.append(payload)
                else:
                    body_parts.append(payload)
    else:
        if sender_override:
            from_display, from_addr = email.utils.parseaddr(sender_override)
            if not from_addr and "@" in sender_override:
                from_addr = sender_override.strip()
        body_parts.append(raw_or_body)

    # Parse HTML bodies for visible text & hidden anchor mismatches
    for html in html_bodies:
        soup = BeautifulSoup(html, "html.parser")
        for a in soup.find_all("a", href=True):
            href = str(a["href"]).strip()
            vis = a.get_text(" ", strip=True)
            if href.startswith(("http://", "https://")):
                if href not in extracted_urls:
                    extracted_urls.append(href)
                # Check if anchor text pretends to be a different domain/URL
                vis_urls = extract_urls(vis)
                if vis_urls:
                    href_host = (urlparse(href).hostname or "").lower()
                    vis_host = (urlparse(vis_urls[0] if "://" in vis_urls[0] else f"https://{vis_urls[0]}").hostname or "").lower()
                    _, href_reg, _ = split_domain_parts(href_host)
                    _, vis_reg, _ = split_domain_parts(vis_host)
                    if href_reg and vis_reg and href_reg != vis_reg:
                        mismatched_links.append({"display_text": vis, "actual_href": href})
        if not body_parts:
            body_parts.append(soup.get_text("\n", strip=True))

    body_text = "\n\n".join(p.strip() for p in body_parts if p and p.strip())
    if subject and subject not in body_text:
        combined_text = f"Subject: {subject}\n\n{body_text}".strip()
    else:
        combined_text = body_text or raw_or_body

    for u in extract_urls(combined_text):
        if u not in extracted_urls:
            extracted_urls.append(u)

    from_domain = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    _, from_reg, _ = split_domain_parts(from_domain)

    # Display name spoofing check
    display_spoof: str | None = None
    lower_disp = from_display.lower()
    if from_display and from_domain:
        for brand in KNOWN_BRANDS:
            b_clean = brand.replace(" ", "")
            if brand in lower_disp:
                officials = OFFICIAL_BRAND_DOMAINS.get(b_clean, set())
                if from_reg not in officials:
                    display_spoof = f"Display name '{from_display}' claims {brand.title()}, but sender domain is '{from_domain}'"
                    break
        if not display_spoof and "@" in from_display and from_display.lower() != from_addr.lower():
            display_spoof = f"Display name embeds another email address ('{from_display}') masking '{from_addr}'"
        if not display_spoof and from_domain in FREE_MAIL_DOMAINS and any(
            role in lower_disp for role in ("ceo", "cfo", "director", "security", "support", "billing", "hr", "payroll", "admin", "irs", "bank")
        ):
            display_spoof = f"Official title/department '{from_display}' sent from free webmail domain '{from_domain}'"

    if display_spoof:
        signals.append(
            RiskSignal(
                id="email-spoof",
                title="Sender Display-Name Spoofing",
                category="header_auth",
                severity="critical",
                impact=28,
                evidence=display_spoof,
                explanation="Scammers set the friendly display name to a trusted brand or executive while sending from an unrelated or free email domain.",
            )
        )

    # Reply-To / Return-Path mismatch
    if reply_to_addr and "@" in reply_to_addr and from_domain:
        reply_dom = reply_to_addr.split("@")[-1].lower()
        _, reply_reg, _ = split_domain_parts(reply_dom)
        if reply_reg and from_reg and reply_reg != from_reg:
            signals.append(
                RiskSignal(
                    id="email-replyto",
                    title="Reply-To Domain Mismatch",
                    category="header_auth",
                    severity="high",
                    impact=22,
                    evidence=f"From: {from_addr} -> Reply-To: {reply_to_addr}",
                    explanation="Replies are silently routed to a different domain controlled by the attacker.",
                )
            )

    if return_path_addr and "@" in return_path_addr and from_domain:
        ret_dom = return_path_addr.split("@")[-1].lower()
        _, ret_reg, _ = split_domain_parts(ret_dom)
        if ret_reg and from_reg and ret_reg != from_reg and spf_status in {"fail", "softfail", "none"}:
            signals.append(
                RiskSignal(
                    id="email-retpath",
                    title="Return-Path & SPF Alignment Failure",
                    category="header_auth",
                    severity="high",
                    impact=18,
                    evidence=f"Return-Path: {return_path_addr} (SPF: {spf_status})",
                    explanation="The actual mail envelope sender differs from the visible From domain and failed alignment.",
                )
            )

    # Authentication failures
    auth_failures = [
        f"{name.upper()}={status}"
        for name, status in (("spf", spf_status), ("dkim", dkim_status), ("dmarc", dmarc_status))
        if status in {"fail", "softfail", "temperror", "permerror", "none"}
    ]
    if any(s in {"fail", "softfail"} for s in (spf_status, dkim_status, dmarc_status)):
        signals.append(
            RiskSignal(
                id="email-auth-fail",
                title="Email Authentication Check Failed",
                category="header_auth",
                severity="critical",
                impact=26,
                evidence=", ".join(auth_failures),
                explanation="SPF, DKIM, or DMARC verification failed, indicating the sender server is not authorized by the claimed domain.",
            )
        )
    elif spf_status == "pass" and dkim_status == "pass" and dmarc_status == "pass" and not display_spoof:
        signals.append(
            RiskSignal(
                id="email-auth-pass",
                title="SPF, DKIM & DMARC Passed",
                category="trust_signal",
                severity="positive",
                impact=-10,
                evidence="spf=pass, dkim=pass, dmarc=pass",
                explanation="Cryptographic sender authentication checks passed for the sending domain.",
            )
        )

    if mismatched_links:
        sample = mismatched_links[0]
        signals.append(
            RiskSignal(
                id="email-html-mismatch",
                title="Deceptive Hidden Hyperlink in HTML",
                category="deceptive_link",
                severity="critical",
                impact=30,
                evidence=f"Shows '{sample['display_text']}' -> Links to '{sample['actual_href']}'",
                explanation="HTML link text displays a trusted address while the underlying destination points to a different domain.",
            )
        )

    if risky_attachments:
        signals.append(
            RiskSignal(
                id="email-attach",
                title="High-Risk Attachment Type",
                category="content_structure",
                severity="critical",
                impact=26,
                evidence=", ".join(risky_attachments[:4]),
                explanation="Executable, script, ISO, or HTML smuggling attachments are commonly used to install malware or harvest credentials offline.",
            )
        )

    report = EmailForensicReport(
        from_display=from_display,
        from_address=from_addr,
        from_domain=from_domain,
        reply_to=reply_to_addr,
        return_path=return_path_addr,
        subject=subject,
        spf_status=spf_status,
        dkim_status=dkim_status,
        dmarc_status=dmarc_status,
        display_name_spoof=display_spoof,
        mismatched_anchor_links=mismatched_links,
        risky_attachments=risky_attachments,
        received_hops=received_hops,
    )
    return report, combined_text, extracted_urls, signals
