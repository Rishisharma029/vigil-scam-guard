from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from app.config import settings
from app.ml.features import (
    KNOWN_BRANDS,
    RISKY_TLDS,
    SHORTENER_DOMAINS,
    levenshtein,
    normalize_homoglyphs,
)
from app.ml.predictor import predict_url_probability
from app.schemas import URLForensicReport

SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.in", "org.in", "net.in", "gov.in",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "com.mx", "co.za", "co.nz",
}

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypalobjects.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com", "azure.com"},
    "google": {"google.com", "googleapis.com", "gmail.com", "youtube.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amazonaws.com", "amzn.to"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "citibank": {"citi.com", "citibank.com"},
    "usps": {"usps.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "ups": {"ups.com"},
    "irs": {"irs.gov"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "metamask": {"metamask.io"},
    "ledger": {"ledger.com"},
    "uniswap": {"uniswap.org"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "telegram": {"telegram.org", "t.me"},
    "stripe": {"stripe.com"},
    "venmo": {"venmo.com"},
    "zelle": {"zellepay.com"},
    "cashapp": {"cash.app"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "discord": {"discord.com", "discord.gg"},
    "norton": {"norton.com", "nortonlifelock.com"},
    "mcafee": {"mcafee.com"},
    "ezpass": {"ezpassny.com", "e-zpassiag.com"},
    "fastrak": {"bayareafastrak.org", "thetollroads.com"},
    "icici": {"icicibank.com"},
    "hdfc": {"hdfcbank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
}


def split_domain_parts(hostname: str) -> tuple[str, str, str]:
    """Returns (subdomain, registrable_domain, tld)."""
    host = (hostname or "").strip(".").lower()
    if not host:
        return "", "", ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or ":" in host:
        return "", host, ""
    parts = host.split(".")
    if len(parts) == 1:
        return "", host, ""
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in SECOND_LEVEL_TLDS:
        reg = ".".join(parts[-3:])
        sub = ".".join(parts[:-3])
        return sub, reg, last_two
    reg = last_two
    sub = ".".join(parts[:-2])
    return sub, reg, parts[-1]


def _is_ip_blocked(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def is_ssrf_safe_host(hostname: str) -> tuple[bool, list[str], str | None]:
    """Validates hostname resolves only to public IPs before outbound inspection."""
    host = (hostname or "").strip().lower()
    if not host or host in {"localhost", "localhost.localdomain"}:
        return False, [], "Localhost target blocked by SSRF guard"
    try:
        # Direct IP literal check
        ipaddress.ip_address(host)
        if _is_ip_blocked(host):
            return False, [], "Private or reserved IP address blocked by SSRF guard"
        return True, [host], None
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos if info[4]})
        if not ips:
            return False, [], "DNS resolution returned no addresses"
        for ip in ips:
            if _is_ip_blocked(ip):
                return False, [], f"Resolved IP ({ip}) is private/internal and blocked by SSRF guard"
        return True, ips, None
    except socket.gaierror as exc:
        return False, [], f"DNS_UNRESOLVED: {exc}"


def detect_brand_impersonation(hostname: str, registrable_domain: str, subdomain: str) -> tuple[str | None, str | None]:
    """Detects brand impersonation via subdomain spoofing or typosquatting."""
    reg_label = registrable_domain.split(".")[0] if registrable_domain else ""
    norm_reg, _ = normalize_homoglyphs(reg_label)
    norm_host, _ = normalize_homoglyphs(hostname)

    for brand in KNOWN_BRANDS:
        b_clean = brand.replace(" ", "")
        if len(b_clean) < 4:
            continue
        officials = OFFICIAL_BRAND_DOMAINS.get(b_clean, set())
        if registrable_domain in officials:
            return None, None

        # Subdomain impersonation (e.g. paypal.com.verify-user.top)
        if b_clean in subdomain or b_clean in norm_host.replace(registrable_domain, ""):
            return brand.title(), f"Brand '{brand.title()}' appears in subdomain while actual domain is '{registrable_domain}'"

        # Brand appended with extra tokens in registrable domain (e.g. paypal-security-verify.top)
        if b_clean in reg_label or b_clean in norm_reg:
            if registrable_domain not in officials:
                return brand.title(), f"Domain '{registrable_domain}' embeds brand name '{brand.title()}' outside official domains"

        # Close edit-distance typosquatting
        if len(reg_label) >= 5 and abs(len(reg_label) - len(b_clean)) <= 2:
            if levenshtein(reg_label, b_clean) == 1 or levenshtein(norm_reg, b_clean) <= 1:
                return brand.title(), f"Domain '{registrable_domain}' closely mimics '{brand.title()}' (typosquatting/homoglyph)"

    return None, None


def _lookup_dns_sync(hostname: str, registrable_domain: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "has_a": False,
        "has_mx": False,
        "has_spf": False,
        "has_dmarc": False,
        "a_records": [],
        "mx_records": [],
        "error": None,
    }
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    resolver.timeout = 2.0

    try:
        a_ans = resolver.resolve(hostname, "A")
        info["has_a"] = True
        info["a_records"] = [str(r) for r in a_ans][:4]
    except Exception:
        pass

    domain_for_mail = registrable_domain or hostname
    try:
        mx_ans = resolver.resolve(domain_for_mail, "MX")
        info["has_mx"] = True
        info["mx_records"] = [str(r.exchange).rstrip(".") for r in mx_ans][:3]
    except Exception:
        pass

    try:
        txt_ans = resolver.resolve(domain_for_mail, "TXT")
        for r in txt_ans:
            val = str(r).lower()
            if "v=spf1" in val:
                info["has_spf"] = True
    except Exception:
        pass

    try:
        dmarc_ans = resolver.resolve(f"_dmarc.{domain_for_mail}", "TXT")
        for r in dmarc_ans:
            if "v=dmarc1" in str(r).lower():
                info["has_dmarc"] = True
    except Exception:
        pass

    return info


def _lookup_tls_sync(hostname: str, port: int = 443) -> dict[str, Any]:
    info: dict[str, Any] = {
        "valid": False,
        "issuer": None,
        "subject_cn": None,
        "not_before": None,
        "not_after": None,
        "days_since_issued": None,
        "error": None,
    }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(der_cert, default_backend())
                issuer_attrs = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME) or cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
                subj_attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
                not_before = cert.not_valid_before_utc
                not_after = cert.not_valid_after_utc
                now = datetime.now(timezone.utc)
                info["valid"] = True
                info["issuer"] = issuer_attrs[0].value if issuer_attrs else "Unknown CA"
                info["subject_cn"] = subj_attrs[0].value if subj_attrs else hostname
                info["not_before"] = not_before.date().isoformat()
                info["not_after"] = not_after.date().isoformat()
                info["days_since_issued"] = max(0, (now - not_before).days)
    except Exception as exc:
        info["error"] = str(exc)[:180]
    return info


async def _lookup_rdap_async(registrable_domain: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "registrar": None,
        "created_at": None,
        "domain_age_days": None,
        "error": None,
    }
    if not registrable_domain or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", registrable_domain):
        return info
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=True) as client:
            resp = await client.get(f"https://rdap.org/domain/{registrable_domain}")
            if resp.status_code != 200:
                info["error"] = f"RDAP returned HTTP {resp.status_code}"
                return info
            data = resp.json()
            for event in data.get("events", []):
                if event.get("eventAction") == "registration":
                    dt_str = event.get("eventDate")
                    if dt_str:
                        created = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
                        info["created_at"] = created.date().isoformat()
                        info["domain_age_days"] = max(0, (datetime.now(timezone.utc) - created).days)
                        break
            for entity in data.get("entities", []):
                roles = entity.get("roles", [])
                if "registrar" in roles:
                    vcard = entity.get("vcardArray", [])
                    if isinstance(vcard, list) and len(vcard) > 1:
                        for prop in vcard[1]:
                            if isinstance(prop, list) and prop and prop[0] == "fn":
                                info["registrar"] = str(prop[3])
                                break
                    if not info["registrar"] and entity.get("handle"):
                        info["registrar"] = str(entity.get("handle"))
                    break
    except Exception as exc:
        info["error"] = str(exc)[:160]
    return info


async def _lookup_wayback_async(registrable_domain: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "has_snapshot": False,
        "snapshot_timestamp": None,
        "snapshot_url": None,
        "error": None,
    }
    if not registrable_domain or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", registrable_domain):
        return info
    try:
        async with httpx.AsyncClient(timeout=3.5) as client:
            resp = await client.get(
                "https://archive.org/wayback/available",
                params={"url": registrable_domain},
            )
            if resp.status_code != 200:
                return info
            closest = resp.json().get("archived_snapshots", {}).get("closest", {})
            if closest.get("available"):
                ts = str(closest.get("timestamp", ""))
                formatted = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
                info["has_snapshot"] = True
                info["snapshot_timestamp"] = formatted
                info["snapshot_url"] = closest.get("url")
    except Exception as exc:
        info["error"] = str(exc)[:120]
    return info


async def _fetch_http_dom_async(start_url: str) -> tuple[list[str], str | None, list[str], str]:
    """Safely fetches HTTP headers/HTML hop-by-hop with SSRF protection on every redirect."""
    redirect_chain: list[str] = [start_url]
    dom_findings: list[str] = []
    current_url = start_url
    final_url: str | None = None
    live_status = "inspected"

    headers = {
        "User-Agent": "VigilForensicInspector/1.0 (+https://localhost/security-audit)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    }

    try:
        async with httpx.AsyncClient(timeout=settings.http_timeout_seconds, follow_redirects=False) as client:
            resp = None
            for _ in range(5):
                parsed = urlparse(current_url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    live_status = "blocked_ssrf"
                    break
                safe, _, reason = await asyncio.to_thread(is_ssrf_safe_host, parsed.hostname)
                if not safe:
                    live_status = "blocked_ssrf"
                    if reason:
                        dom_findings.append(reason)
                    break

                resp = await client.get(current_url, headers=headers)
                if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                    nxt = urljoin(current_url, resp.headers["location"])
                    redirect_chain.append(nxt)
                    current_url = nxt
                    continue
                break

            if resp is None or live_status == "blocked_ssrf":
                return redirect_chain, final_url, dom_findings, live_status

            final_url = str(resp.url)
            content_type = resp.headers.get("content-type", "").lower()
            raw_body = resp.content[: settings.max_fetch_bytes]
            if "html" in content_type or b"<html" in raw_body[:1024].lower():
                html = raw_body.decode("utf-8", errors="replace")
                soup = BeautifulSoup(html, "html.parser")
                final_host = (urlparse(final_url).hostname or "").lower()
                _, final_reg, _ = split_domain_parts(final_host)

                title_text = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
                if title_text:
                    lower_title = title_text.lower()
                    for brand in KNOWN_BRANDS:
                        b_clean = brand.replace(" ", "")
                        if len(b_clean) >= 4 and brand in lower_title:
                            officials = OFFICIAL_BRAND_DOMAINS.get(b_clean, set())
                            if final_reg not in officials:
                                dom_findings.append(
                                    f"Page title mentions '{brand.title()}' ('{title_text[:60]}') on unrelated domain '{final_reg}'"
                                )

                # Inspect forms for credential / payment harvesting
                for form in soup.find_all("form"):
                    action = (form.get("action") or "").strip()
                    inputs = form.find_all("input")
                    has_password = any((inp.get("type") or "").lower() == "password" for inp in inputs)
                    input_blob = " ".join(
                        f"{inp.get('name', '')} {inp.get('id', '')} {inp.get('placeholder', '')}"
                        for inp in inputs
                    ).lower()
                    has_sensitive_field = any(
                        kw in input_blob
                        for kw in ("card", "cvv", "ssn", "pin", "seed", "mnemonic", "recovery", "otp", "passcode")
                    )
                    if has_password or has_sensitive_field:
                        if action.startswith("http"):
                            action_host = (urlparse(action).hostname or "").lower()
                            _, action_reg, _ = split_domain_parts(action_host)
                            if action_reg and action_reg != final_reg:
                                dom_findings.append(
                                    f"Credential/payment form submits externally to '{action_reg}' instead of '{final_reg}'"
                                )
                        elif urlparse(final_url).scheme != "https":
                            dom_findings.append("Sensitive login/payment form served over unencrypted HTTP")

                # Hidden iframes or meta refresh
                for iframe in soup.find_all("iframe"):
                    style = (iframe.get("style") or "").replace(" ", "").lower()
                    if "display:none" in style or "visibility:hidden" in style or iframe.get("width") == "0":
                        dom_findings.append("Hidden iframe detected inside page DOM")
                        break

                if soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)}):
                    dom_findings.append("Meta-refresh automatic redirect tag present")

                lower_html = html.lower()
                if "eth_requestaccounts" in lower_html or "walletconnect" in lower_html:
                    if final_reg not in {"uniswap.org", "opensea.io", "coinbase.com", "metamask.io", "etherscan.io"}:
                        dom_findings.append("Web3 wallet-connection / signature script detected on unverified domain")
                if "oncontextmenu" in lower_html and "return false" in lower_html:
                    dom_findings.append("Page disables browser right-click context menu (common phishing evasion)")

                # Cross-domain brand favicon / logo asset hotlinking detection (ignore cloud CDN domains)
                cdn_exclusions = {"amazonaws.com", "googleapis.com", "azure.com", "youtube.com"}
                for tag in soup.find_all(["link", "img"], limit=35):
                    rel = " ".join(tag.get("rel") or []).lower() if tag.name == "link" else ""
                    if tag.name == "link" and "icon" not in rel:
                        continue
                    asset_url = str(tag.get("href") or tag.get("src") or "").strip()
                    if asset_url.startswith("http"):
                        a_host = (urlparse(asset_url).hostname or "").lower()
                        _, a_reg, _ = split_domain_parts(a_host)
                        if a_reg and a_reg != final_reg and a_reg not in cdn_exclusions:
                            asset_lower = asset_url.lower()
                            is_brand_mark = ("icon" in rel) or any(k in asset_lower for k in ("favicon", "logo", "brand", "apple-touch"))
                            if not is_brand_mark:
                                continue
                            for brand, officials in OFFICIAL_BRAND_DOMAINS.items():
                                if a_reg in officials and final_reg not in officials:
                                    dom_findings.append(
                                        f"Hotlinks official {brand.title()} logo/icon ('{a_reg}') onto unrelated domain '{final_reg}'"
                                    )
                                    break

    except httpx.TimeoutException:
        live_status = "unreachable"
        dom_findings.append("Target timed out during live inspection")
    except Exception as exc:
        live_status = "unreachable"
        dom_findings.append(f"Live HTTP fetch unavailable: {str(exc)[:120]}")

    return redirect_chain, final_url, dom_findings, live_status


async def inspect_url_async(raw_url: str, live_lookup: bool = True) -> URLForensicReport:
    cleaned = (raw_url or "").strip()
    normalized = cleaned if "://" in cleaned else f"https://{cleaned}"
    parsed = urlparse(normalized)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    subdomain, reg_domain, tld = split_domain_parts(host)
    path_query = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

    ml_prob = predict_url_probability(normalized)
    flags: list[str] = []

    _, homoglyph_detected = normalize_homoglyphs(host)
    punycode_domain = host if "xn--" in host else None
    is_shortener = any(host == s or host.endswith(f".{s}") for s in SHORTENER_DOMAINS)
    is_ip_literal = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))

    impersonated_brand, brand_reason = detect_brand_impersonation(host, reg_domain, subdomain)
    if brand_reason:
        flags.append(brand_reason)
    if homoglyph_detected:
        flags.append("Internationalized / lookalike characters (IDN homoglyph or punycode) detected in domain")
    if "@" in cleaned:
        flags.append("URL contains '@' authority trap masking the true destination domain")
    if is_ip_literal:
        flags.append("URL points directly to a raw IP address instead of a registered domain")
    if is_shortener:
        flags.append("URL shortener obscures the true destination until clicked")
    if tld in RISKY_TLDS:
        flags.append(f"Top-level domain '.{tld}' has elevated abuse prevalence in phishing campaigns")
    if scheme == "http":
        flags.append("Uses unencrypted HTTP instead of HTTPS")
    if parsed.port not in (None, 80, 443):
        flags.append(f"Non-standard port ({parsed.port}) specified in URL")
    if subdomain.count(".") >= 2:
        flags.append(f"Deeply nested subdomains ({subdomain}) often used to hide the true domain")

    dns_info: dict[str, Any] = {}
    tls_info: dict[str, Any] = {}
    rdap_info: dict[str, Any] = {}
    archive_info: dict[str, Any] = {}
    redirect_chain: list[str] = []
    final_url: str | None = None
    dom_findings: list[str] = []
    live_status = "skipped"

    if live_lookup and host:
        safe, _, ssrf_reason = await asyncio.to_thread(is_ssrf_safe_host, host)
        if not safe:
            if ssrf_reason and ssrf_reason.startswith("DNS_UNRESOLVED:"):
                live_status = "dns_unresolved"
                flags.append("Domain does not resolve in public DNS (NXDOMAIN or inactive phishing host)")
            else:
                live_status = "blocked_ssrf"
                if ssrf_reason:
                    flags.append(ssrf_reason)
        else:
            dns_task = asyncio.to_thread(_lookup_dns_sync, host, reg_domain)
            tls_task = asyncio.to_thread(_lookup_tls_sync, host, parsed.port or 443) if scheme == "https" else asyncio.sleep(0, result={})
            rdap_task = _lookup_rdap_async(reg_domain)
            archive_task = _lookup_wayback_async(reg_domain)
            http_task = _fetch_http_dom_async(normalized)

            dns_info, tls_info, rdap_info, archive_info, (redirect_chain, final_url, dom_findings, live_status) = await asyncio.gather(
                dns_task, tls_task, rdap_task, archive_task, http_task
            )

            if dns_info and not dns_info.get("has_a"):
                flags.append("Domain has no live DNS A record")
            if dns_info and not dns_info.get("has_mx") and not dns_info.get("has_dmarc"):
                flags.append("Domain lacks email authentication records (MX/DMARC)")

            if tls_info:
                if tls_info.get("error"):
                    flags.append(f"TLS certificate verification failed: {tls_info['error'][:90]}")
                elif tls_info.get("days_since_issued") is not None and tls_info["days_since_issued"] <= 14:
                    flags.append(f"TLS certificate was freshly issued {tls_info['days_since_issued']} days ago")

            age_days = rdap_info.get("domain_age_days")
            if age_days is not None:
                if age_days < 30:
                    flags.append(f"Newly registered domain ({age_days} days old via RDAP)")
                elif age_days < 90:
                    flags.append(f"Young domain ({age_days} days old via RDAP)")

            if len(redirect_chain) > 1 and final_url:
                final_host = (urlparse(final_url).hostname or "").lower()
                _, final_reg, _ = split_domain_parts(final_host)
                if final_reg and reg_domain and final_reg != reg_domain:
                    flags.append(f"Redirects across domain boundary from '{reg_domain}' to '{final_reg}'")

            for finding in dom_findings:
                if finding not in flags:
                    flags.append(finding)

    # Compute calibrated URL risk score (0-100)
    score = ml_prob * 55.0
    if impersonated_brand:
        score += 32.0
    if homoglyph_detected:
        score += 24.0
    if "@" in cleaned:
        score += 25.0
    if is_ip_literal:
        score += 20.0
    if is_shortener:
        score += 14.0
    if tld in RISKY_TLDS:
        score += 12.0
    if scheme == "http":
        score += 8.0
    if rdap_info.get("domain_age_days") is not None:
        age = rdap_info["domain_age_days"]
        if age < 30:
            score += 22.0
        elif age < 90:
            score += 10.0
        elif age > 1825 and not impersonated_brand:
            score -= 14.0
    if tls_info.get("error"):
        score += 12.0
    elif tls_info.get("valid") and tls_info.get("days_since_issued", 0) > 60 and not impersonated_brand:
        score -= 5.0
    if dom_findings:
        score += min(len(dom_findings) * 14.0, 28.0)

    # Known official domain strong safeguard
    for brand_officials in OFFICIAL_BRAND_DOMAINS.values():
        if reg_domain in brand_officials and not ("@" in cleaned or homoglyph_detected):
            score = min(score, 12.0)

    bounded_score = max(0, min(100, int(round(score))))

    return URLForensicReport(
        url=cleaned,
        normalized_url=normalized,
        scheme=scheme,
        subdomain=subdomain,
        registrable_domain=reg_domain or host,
        tld=tld,
        path_query=path_query,
        risk_score=bounded_score,
        ml_probability=round(ml_prob, 4),
        impersonated_brand=impersonated_brand,
        homoglyph_detected=homoglyph_detected,
        punycode_domain=punycode_domain,
        is_shortener=is_shortener,
        is_ip_literal=is_ip_literal,
        redirect_chain=redirect_chain,
        final_url=final_url,
        live_status=live_status,
        dns_info=dns_info,
        tls_info=tls_info,
        rdap_info=rdap_info,
        archive_info=archive_info,
        dom_findings=dom_findings,
        flags=flags,
    )
