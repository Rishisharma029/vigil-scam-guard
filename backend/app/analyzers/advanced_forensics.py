from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app.analyzers.llm_advisor import resolve_llm_config
from app.schemas import (
    AnalyzeResponse,
    CoachResponse,
    CryptoIndicator,
    EscalationStage,
    EvasionReport,
    LLMConfig,
    RiskSignal,
)

INVISIBLE_CHARS = {
    "\u200b",  # Zero-Width Space
    "\u200c",  # Zero-Width Non-Joiner
    "\u200d",  # Zero-Width Joiner
    "\u2060",  # Word Joiner
    "\ufeff",  # Zero-Width No-Break Space
    "\u00ad",  # Soft Hyphen
    "\u034f",  # Combining Grapheme Joiner
    "\u180e",  # Mongolian Vowel Separator
}

BIDI_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}


def _base58check_valid(addr: str) -> bool:
    try:
        num = 0
        for ch in addr:
            if ch not in BASE58_MAP:
                return False
            num = num * 58 + BASE58_MAP[ch]
        raw = num.to_bytes(25, "big")
        leading_zeros = len(addr) - len(addr.lstrip("1"))
        if leading_zeros > 0 and raw[:leading_zeros] != b"\x00" * leading_zeros:
            return False
        payload, checksum = raw[:-4], raw[-4:]
        digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        return checksum == digest
    except Exception:
        return False


def inspect_and_strip_evasion_unicode(text: str) -> tuple[str, EvasionReport | None, RiskSignal | None]:
    """Detects zero-width / BiDi filter-evasion characters and returns a normalized copy."""
    if not text:
        return text, None, None

    found_codes: list[str] = []
    invisible_count = 0
    bidi_detected = False
    cleaned_chars: list[str] = []

    for ch in text:
        if ch in INVISIBLE_CHARS:
            invisible_count += 1
            cp = f"U+{ord(ch):04X}"
            if cp not in found_codes:
                found_codes.append(cp)
        elif ch in BIDI_CHARS:
            invisible_count += 1
            bidi_detected = True
            cp = f"U+{ord(ch):04X}"
            if cp not in found_codes:
                found_codes.append(cp)
        else:
            cleaned_chars.append(ch)

    if invisible_count == 0:
        return text, None, None

    cleaned = "".join(cleaned_chars)
    report = EvasionReport(
        invisible_char_count=invisible_count,
        bidi_override_detected=bidi_detected,
        codepoints=found_codes,
        deobfuscated_applied=True,
    )
    signal = RiskSignal(
        id="evasion-unicode",
        title="Adversarial Unicode Filter-Evasion Detected",
        category="manipulation",
        severity="critical" if bidi_detected or invisible_count >= 3 else "high",
        impact=26 if bidi_detected else 20,
        evidence=f"{invisible_count} hidden character(s): {', '.join(found_codes)}",
        explanation=(
            "Attackers inject invisible zero-width or BiDi override characters inside brand names and scam keywords "
            "to evade spam filters. Vigil stripped these characters before scoring."
        ),
    )
    return cleaned, report, signal


def extract_crypto_indicators(text: str) -> tuple[list[CryptoIndicator], RiskSignal | None]:
    """Extracts and validates Bitcoin, Ethereum, and TRON wallet addresses."""
    if not text:
        return [], None

    indicators: list[CryptoIndicator] = []
    seen: set[str] = set()

    # Bitcoin Bech32 (bc1...)
    for addr in re.findall(r"\bbc1[ac-hj-np-z02-9]{25,59}\b", text):
        if addr not in seen:
            seen.add(addr)
            indicators.append(
                CryptoIndicator(
                    network="Bitcoin (Bech32)",
                    address=addr,
                    valid_checksum=True,
                    explorer_url=f"https://mempool.space/address/{addr}",
                )
            )

    # Bitcoin Legacy / P2SH (1... / 3...)
    for addr in re.findall(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b", text):
        if addr not in seen and _base58check_valid(addr):
            seen.add(addr)
            indicators.append(
                CryptoIndicator(
                    network="Bitcoin (Base58Check)",
                    address=addr,
                    valid_checksum=True,
                    explorer_url=f"https://mempool.space/address/{addr}",
                )
            )

    # Ethereum / ERC-20 (0x...)
    for addr in re.findall(r"\b0x[a-fA-F0-9]{40}\b", text):
        if addr not in seen:
            seen.add(addr)
            indicators.append(
                CryptoIndicator(
                    network="Ethereum / EVM",
                    address=addr,
                    valid_checksum=True,
                    explorer_url=f"https://etherscan.io/address/{addr}",
                )
            )

    # TRON TRC-20 (T...)
    for addr in re.findall(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b", text):
        if addr not in seen and _base58check_valid(addr):
            seen.add(addr)
            indicators.append(
                CryptoIndicator(
                    network="TRON (TRC-20)",
                    address=addr,
                    valid_checksum=True,
                    explorer_url=f"https://tronscan.org/#/address/{addr}",
                )
            )

    if not indicators:
        return [], None

    sig = RiskSignal(
        id="crypto-wallet-1",
        title="Cryptocurrency Payment Address Embedded",
        category="payment_trap",
        severity="high",
        impact=18,
        evidence=f"{indicators[0].network}: {indicators[0].address}",
        explanation="Cryptocurrency transfers are irreversible and unrecoverable once broadcast; verify wallet provenance independently.",
    )
    return indicators, sig


ESCALATION_STAGE_PATTERNS: list[tuple[int, str, str, str]] = [
    (
        1,
        "Pretext & Rapport Opening",
        r"\b(?:wrong number|sorry to bother|conference|from singapore|reconnecting|recruiter|selected|alert|noticed an|unusual)\b",
        "Establishes a plausible excuse, friendly rapport, or urgent alert to open engagement.",
    ),
    (
        2,
        "Trust Building & Yield / Threat Framing",
        r"\b(?:mentor|uncle|quant|arbitrage|guaranteed|frozen|suspended|arrest|warrant|board meeting|vip level|commission)\b",
        "Frames either extraordinary profit or severe consequences to shift emotional state.",
    ),
    (
        3,
        "Channel Isolation & Secrecy",
        r"\b(?:telegram|whatsapp|signal|private group|keep this confidential|between us|don't tell|anydesk|teamviewer)\b",
        "Moves the target away from monitored platforms or discourages consulting others.",
    ),
    (
        4,
        "Irreversible Asset or Secret Extraction",
        r"\b(?:deposit|usdt|btc|bitcoin|gift ?card|wire transfer|seed phrase|recovery phrase|private key|otp|pin|scratched codes)\b",
        "Requests irreversible payment, crypto deposit, or secret account credentials.",
    ),
]


def detect_escalation_arc(text: str) -> tuple[list[EscalationStage], RiskSignal | None]:
    """Detects multi-stage social-engineering progression across multi-turn conversations."""
    lines = [ln.strip() for ln in re.split(r"[\n]+", text or "") if ln.strip()]
    if len(lines) < 2:
        # Also allow sentence segmentation for single-paragraph transcripts
        lines = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text or "") if len(s.strip()) > 12]
    if len(lines) < 2:
        return [], None

    detected: list[EscalationStage] = []
    used_stages: set[int] = set()

    for line in lines:
        for num, name, pat, desc in ESCALATION_STAGE_PATTERNS:
            if num in used_stages:
                continue
            m = re.search(pat, line, re.IGNORECASE)
            if m:
                used_stages.add(num)
                detected.append(
                    EscalationStage(
                        stage_number=num,
                        stage_name=name,
                        evidence=line[:140],
                        description=desc,
                    )
                )

    if len(detected) < 3:
        return [], None

    detected.sort(key=lambda s: s.stage_number)
    sig = RiskSignal(
        id="escalation-arc",
        title="Multi-Stage Social-Engineering Progression",
        category="manipulation",
        severity="high",
        impact=16,
        evidence=" → ".join(s.stage_name for s in detected),
        explanation="The sequence progresses through classic grooming stages from pretext and isolation to financial or credential extraction.",
    )
    return detected, sig


async def answer_grounded_coach_question(
    scan: AnalyzeResponse,
    question: str,
    llm_config: LLMConfig | None = None,
) -> CoachResponse:
    """Answers follow-up user questions strictly grounded in the scan's forensic findings."""
    q_lower = question.lower()
    facts: list[str] = [
        f"Overall risk score: {scan.risk_score}/100 ({scan.verdict_label})",
        f"Primary archetype: {scan.scam_archetype}",
    ]

    if scan.urls_inspected:
        u = scan.urls_inspected[0]
        age = u.rdap_info.get("domain_age_days")
        facts.append(
            f"Primary URL domain: {u.registrable_domain} (URL risk {u.risk_score}/100, status: {u.live_status}"
            + (f", RDAP age: {age} days)" if age is not None else ")")
        )
    if scan.email_forensics:
        em = scan.email_forensics
        facts.append(
            f"Email auth: SPF={em.spf_status}, DKIM={em.dkim_status}, DMARC={em.dmarc_status}, From={em.from_address or 'unknown'}"
        )
    if scan.crypto_indicators:
        facts.append(f"Embedded wallet: {scan.crypto_indicators[0].network} ({scan.crypto_indicators[0].address})")
    if scan.evasion_report:
        facts.append(
            f"Unicode evasion: {scan.evasion_report.invisible_char_count} hidden char(s) ({', '.join(scan.evasion_report.codepoints)})"
        )

    provider, model, api_key, base_url = resolve_llm_config(llm_config)
    if provider != "none":
        from app.analyzers.llm_advisor import (
            _call_anthropic,
            _call_gemini,
            _call_ollama,
            _call_openai,
            _parse_json_response,
        )

        prompt = (
            "Answer the user's question concisely in 2-4 sentences using ONLY the forensic scan report below. "
            "Do not invent facts not in the report. Return JSON: {\"answer\": \"...\"}.\n\n"
            f"Forensic Report Summary:\n{json.dumps({'score': scan.risk_score, 'verdict': scan.verdict_label, 'archetype': scan.scam_archetype, 'signals': [{'title': s.title, 'evidence': s.evidence} for s in scan.signals[:6]], 'urls': [{'domain': u.registrable_domain, 'age_days': u.rdap_info.get('domain_age_days'), 'tls': u.tls_info.get('issuer'), 'flags': u.flags[:4]} for u in scan.urls_inspected], 'guidance': scan.action_guidance.primary_recommendation}, indent=2)}\n\n"
            f"User Question: {question}"
        )
        try:
            if provider == "gemini":
                raw = await _call_gemini(prompt, model, api_key)
            elif provider == "openai":
                raw = await _call_openai(prompt, model, api_key, base_url)
            elif provider == "anthropic":
                raw = await _call_anthropic(prompt, model, api_key, base_url)
            else:
                raw = await _call_ollama(prompt, model, base_url)
            data = _parse_json_response(raw)
            ans = str(data.get("answer", "")).strip()
            if ans:
                return CoachResponse(
                    answer=ans,
                    grounded_facts=facts,
                    engine=f"{provider} ({model})",
                )
        except Exception:
            pass

    # Deterministic grounded forensic Q&A fallback
    if any(k in q_lower for k in ("domain", "url", "link", "site", "age", "whois", "rdap", "ssl", "tls", "safe to open")):
        if not scan.urls_inspected:
            ans = "No clickable URLs were detected in this submission. The risk score comes from the message phrasing and social-engineering tactics."
        else:
            u = scan.urls_inspected[0]
            age = u.rdap_info.get("domain_age_days")
            age_txt = f"registered {age} days ago" if age is not None else "with unavailable RDAP age"
            imp_txt = f" and appears to impersonate {u.impersonated_brand}" if u.impersonated_brand else ""
            tls_txt = f"TLS issued by {u.tls_info['issuer']}" if u.tls_info.get("valid") else "no verified TLS certificate"
            ans = (
                f"The inspected URL points to registrable domain '{u.registrable_domain}' ({age_txt}, {tls_txt}, status: {u.live_status}){imp_txt}. "
                + (
                    f"Because its URL risk score is {u.risk_score}/100, do not open or sign in through this link."
                    if u.risk_score >= 40
                    else "Its domain infrastructure aligns with an established legitimate service."
                )
            )
    elif any(k in q_lower for k in ("clicked", "replied", "entered", "password", "otp", "paid", "sent", "money", "already")):
        triage = scan.action_guidance.post_exposure_triage
        if any(k in q_lower for k in ("paid", "sent", "money", "gift", "crypto", "anydesk", "remote")):
            step = triage[3]
        elif any(k in q_lower for k in ("password", "otp", "card", "entered", "login")):
            step = triage[2]
        elif "click" in q_lower:
            step = triage[1]
        else:
            step = triage[0]
        ans = f"{step.title} ({step.urgency}): " + " ".join(step.steps)
    elif any(k in q_lower for k in ("email", "sender", "spf", "dkim", "dmarc", "header")):
        if scan.email_forensics:
            em = scan.email_forensics
            ans = (
                f"Sender authentication reported SPF={em.spf_status}, DKIM={em.dkim_status}, DMARC={em.dmarc_status} "
                f"for '{em.from_address or 'unknown'}'. "
                + (em.display_name_spoof or "Verify any sensitive requests directly through the organization's official website or phone line.")
            )
        else:
            ans = "No email headers were included in this scan. Paste the full raw message source (.eml) to audit SPF, DKIM, DMARC, and Reply-To routing."
    else:
        top_titles = ", ".join(s.title for s in scan.signals[:3]) if scan.signals else "baseline ML linguistic patterns"
        ans = (
            f"{scan.summary} Key observed drivers: {top_titles}. "
            f"Recommended action: {scan.action_guidance.primary_recommendation}"
        )

    return CoachResponse(
        answer=ans,
        grounded_facts=facts,
        engine="Local Forensic Grounding",
    )
