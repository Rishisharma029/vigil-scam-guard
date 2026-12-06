from __future__ import annotations

import asyncio
import re
import uuid
from datetime import datetime, timezone

from app.analyzers.advanced_forensics import (
    detect_escalation_arc,
    extract_crypto_indicators,
    inspect_and_strip_evasion_unicode,
)
from app.analyzers.email_analyzer import looks_like_raw_email, parse_and_analyze_email
from app.analyzers.llm_advisor import synthesize_llm_reasoning
from app.analyzers.text_analyzer import analyze_text_forensics
from app.analyzers.url_analyzer import inspect_url_async
from app.ml.features import extract_urls
from app.ml.predictor import predict_text_assessment
from app.schemas import (
    ActionGuidance,
    AnalyzeRequest,
    AnalyzeResponse,
    DetectedMode,
    ExposureTriageStep,
    FileForensicReport,
    RiskSignal,
    URLForensicReport,
    VerdictLevel,
)

SINGLE_URL_PATTERN = re.compile(
    r"^(?:https?://|www\.)?[^\s/$.?#].[^\s]*$",
    re.IGNORECASE,
)


def detect_input_mode(content: str, requested_mode: str, subject: str | None, sender: str | None) -> DetectedMode:
    if requested_mode in {"message", "email", "url"}:
        return requested_mode  # type: ignore[return-value]
    stripped = (content or "").strip()
    if looks_like_raw_email(stripped) or subject or sender:
        return "email"
    if "\n" not in stripped and " " not in stripped and "." in stripped:
        if stripped.startswith(("http://", "https://", "www.")) or re.fullmatch(
            r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?", stripped
        ):
            return "url"
    return "message"


def _compute_verdict(score: int) -> tuple[VerdictLevel, str]:
    if score >= 85:
        return "critical", "Critical Scam Threat"
    if score >= 65:
        return "high_risk", "High Risk"
    if score >= 40:
        return "suspicious", "Suspicious"
    if score >= 20:
        return "low_risk", "Low Risk"
    return "safe", "Likely Safe"


def _build_action_guidance(
    verdict: VerdictLevel,
    archetype: str,
    urls: list[URLForensicReport],
    signals: list[RiskSignal],
) -> ActionGuidance:
    is_risky = verdict in {"suspicious", "high_risk", "critical"}
    impersonated = next((u.impersonated_brand for u in urls if u.impersonated_brand), None)
    brand_label = impersonated or "the claimed organization"

    if not is_risky:
        return ActionGuidance(
            primary_recommendation="No clear scam indicators were found, though basic verification habits still apply before sharing sensitive details.",
            do_steps=[
                "Confirm the sender or website domain matches the organization's official address before replying or logging in.",
                "Navigate via your own saved bookmark or official mobile app whenever a message involves payments or account changes.",
            ],
            dont_steps=[
                "Do not share one-time passcodes (OTP), passwords, or recovery phrases even with seemingly routine notices.",
            ],
            verification_steps=[
                "Check your account activity directly inside the official app or website rather than relying solely on message notifications.",
            ],
            safe_reply_template=None,
            post_exposure_triage=[
                ExposureTriageStep(
                    stage="read_only",
                    title="Only read the message",
                    urgency="Routine",
                    steps=["No action required unless something feels unusual about the context."],
                ),
                ExposureTriageStep(
                    stage="clicked_link",
                    title="Clicked a link",
                    urgency="Low",
                    steps=["Verify the address bar shows the official HTTPS domain before entering any information."],
                ),
                ExposureTriageStep(
                    stage="entered_credentials",
                    title="Entered credentials",
                    urgency="Precautionary",
                    steps=["If you did not expect a login prompt, update your password and review active sessions."],
                ),
                ExposureTriageStep(
                    stage="sent_money_or_remote_access",
                    title="Sent money or installed software",
                    urgency="Review",
                    steps=["Confirm the recipient independently by voice or official statement before authorizing further transfers."],
                ),
            ],
        )

    do_steps = [
        f"Verify independently by opening {brand_label}'s official app or typing its verified domain manually.",
        "Block the sender and delete the message or report it as phishing/spam inside your messaging or mail client.",
        "Preserve screenshots or message headers if you need to report attempted fraud or dispute a charge.",
    ]
    dont_steps = [
        "Do not click embedded links, scan included QR codes, or open unexpected attachments.",
        "Do not call phone numbers listed inside the suspicious message or invoice.",
        "Do not share OTP/2FA codes, PINs, SSNs, gift card codes, or crypto recovery seed phrases.",
    ]
    verification_steps = [
        "Use a trusted phone number from the back of your bank card or the organization's official website.",
        "If a colleague or executive requested an urgent payment or gift cards, verify with them via a live voice call on their known number.",
    ]

    safe_reply: str | None = None
    if "Business Email Compromise" in archetype or "Invoice" in archetype:
        primary = "Do not send funds, gift cards, or update bank routing details. Verify this request out-of-band by calling the sender at a known number."
        do_steps.insert(0, "Alert your finance/IT team and verify any bank-detail changes through an established phone callback.")
        safe_reply = (
            "Hi [Name], per our verification policy for urgent payment or banking updates, "
            "I need to confirm this directly by voice on your verified phone extension before taking action."
        )
    elif "Crypto" in archetype or "Investment" in archetype:
        primary = "Do not connect your wallet, enter a recovery phrase, or deposit crypto. Legitimate platforms never ask for seed phrases or upfront unlock taxes."
        dont_steps.insert(0, "Never type your 12-word or 24-word seed phrase into any website or form.")
        safe_reply = "I do not participate in third-party trading groups or wallet-sync requests. Please do not contact me further."
    elif "Tech Support" in archetype:
        primary = "Do not call the support number or install AnyDesk/TeamViewer. Close the warning and inspect billing directly in your real account."
        dont_steps.insert(0, "Never grant remote desktop control to an unsolicited caller or pop-up.")
        safe_reply = "I will check my subscription status directly through my official account portal and will not use remote-support tools."
    elif "Employment" in archetype:
        primary = "Do not pay upfront onboarding fees, deposit emailed checks, or move to WhatsApp/Telegram task boards."
        safe_reply = "Thank you, I only apply and complete onboarding through official company careers portals and verified corporate email domains."
    elif "Delivery" in archetype:
        primary = "Do not pay small redelivery or toll fees via text links. Check your parcel or toll balance directly on the carrier's official website."
    else:
        primary = "Do not click links, enter credentials, or reply. Independently verify the alert through the official app or website."

    triage = [
        ExposureTriageStep(
            stage="read_only",
            title="I only read the message",
            urgency="Safe — Preventive Action",
            steps=[
                "Opening a text or email alone does not compromise your device as long as you did not click links, open attachments, or reply.",
                "Mark the message as spam/phishing and block the sender.",
            ],
        ),
        ExposureTriageStep(
            stage="clicked_link",
            title="I clicked the link (did not submit info)",
            urgency="Low to Moderate",
            steps=[
                "Close the browser tab immediately and clear site data/cookies if anything loaded.",
                "If a file downloaded (especially .exe, .iso, .dmg, .apk, .html), delete it without opening it and run a full antivirus scan.",
            ],
        ),
        ExposureTriageStep(
            stage="entered_credentials",
            title="I entered a password, OTP, or card",
            urgency="Urgent — Act Immediately",
            steps=[
                "Change your password immediately on the real official website, plus any other account where you reused that password.",
                "Revoke active login sessions / connected apps and enable app-based or hardware-key MFA.",
                "If you entered payment card or SSN details, lock your card via your bank's official number and place a credit freeze.",
            ],
        ),
        ExposureTriageStep(
            stage="sent_money_or_remote_access",
            title="I sent money, gift cards, crypto, or allowed remote access",
            urgency="Critical — Emergency Recovery",
            steps=[
                "If remote access software (AnyDesk/TeamViewer) was installed, disconnect from Wi-Fi/internet immediately, uninstall the tool, and scan the device.",
                "Call your bank or payment provider immediately using the number on your card to attempt a wire recall, ACH hold, or fraud dispute.",
                "Keep gift card receipts and transaction hashes, and file reports with local law enforcement and ReportFraud.ftc.gov / ic3.gov (or your national cybercrime portal).",
            ],
        ),
    ]

    return ActionGuidance(
        primary_recommendation=primary,
        do_steps=do_steps,
        dont_steps=dont_steps,
        verification_steps=verification_steps,
        safe_reply_template=safe_reply,
        post_exposure_triage=triage,
    )


def _compose_summary(
    verdict_label: str,
    score: int,
    archetype: str,
    signals: list[RiskSignal],
    urls: list[URLForensicReport],
) -> str:
    negative_sigs = sorted([s for s in signals if s.impact > 0], key=lambda s: s.impact, reverse=True)
    positive_sigs = [s for s in signals if s.impact < 0]

    if score < 25:
        if positive_sigs:
            return (
                f"Assessed as {verdict_label} ({score}/100). Found mitigating trust indicators "
                f"({positive_sigs[0].title.lower()}) and no strong social-engineering or deceptive-link evidence."
            )
        return f"Assessed as {verdict_label} ({score}/100). Content and links show normal communication structure without high-risk scam patterns."

    top_reasons = [s.title.lower() for s in negative_sigs[:3]]
    url_brands = [u.impersonated_brand for u in urls if u.impersonated_brand]
    parts = [f"Assessed as {verdict_label} ({score}/100) matching {archetype}."]
    if top_reasons:
        parts.append(f"Key drivers include {', '.join(top_reasons)}.")
    if url_brands:
        parts.append(f"Embedded links show signs of impersonating {url_brands[0]}.")
    return " ".join(parts)


async def run_analysis_pipeline(
    req: AnalyzeRequest,
    file_forensics: FileForensicReport | None = None,
    extra_urls: list[str] | None = None,
    forced_mode: DetectedMode | None = None,
) -> AnalyzeResponse:
    detected_mode: DetectedMode = forced_mode or detect_input_mode(
        req.content, req.mode, req.subject, req.sender
    )

    email_report = None
    email_signals: list[RiskSignal] = []
    raw_content, evasion_report, evasion_signal = inspect_and_strip_evasion_unicode(req.content.strip())
    analyzed_text = raw_content
    discovered_urls = list(extra_urls or [])

    if detected_mode == "email" or looks_like_raw_email(analyzed_text):
        email_report, parsed_text, html_urls, email_signals = parse_and_analyze_email(
            analyzed_text, subject_override=req.subject, sender_override=req.sender
        )
        analyzed_text, parsed_evasion, parsed_evasion_sig = inspect_and_strip_evasion_unicode(parsed_text)
        if parsed_evasion and not evasion_report:
            evasion_report = parsed_evasion
            evasion_signal = parsed_evasion_sig
        for u in html_urls:
            if u not in discovered_urls:
                discovered_urls.append(u)

    crypto_indicators, crypto_signal = extract_crypto_indicators(analyzed_text)
    escalation_arc, escalation_signal = detect_escalation_arc(analyzed_text)

    for u in extract_urls(analyzed_text):
        if u not in discovered_urls:
            discovered_urls.append(u)

    if detected_mode == "url" and not discovered_urls:
        discovered_urls = [analyzed_text]

    # Inspect up to 4 unique URLs concurrently
    urls_to_inspect = discovered_urls[:4]
    url_reports: list[URLForensicReport] = []
    if urls_to_inspect:
        url_reports = await asyncio.gather(
            *[inspect_url_async(u, live_lookup=req.live_lookup) for u in urls_to_inspect]
        )

    max_url_prob = max((u.ml_probability for u in url_reports), default=None)
    max_url_score = max((u.risk_score for u in url_reports), default=0)

    # Text forensics & ML prediction
    text_signals, highlights, manipulation_tactics, _ = analyze_text_forensics(
        analyzed_text, urls_in_text=discovered_urls
    )
    ml_assessment, archetype_matches = predict_text_assessment(analyzed_text, url_prob=max_url_prob)

    # Convert URL findings into structured RiskSignals
    url_signals: list[RiskSignal] = []
    for idx, u in enumerate(url_reports, start=1):
        if u.impersonated_brand:
            url_signals.append(
                RiskSignal(
                    id=f"url-{idx}-brand",
                    title=f"Domain Impersonates {u.impersonated_brand}",
                    category="deceptive_link",
                    severity="critical",
                    impact=30,
                    evidence=f"{u.registrable_domain} (URL: {u.url[:80]})",
                    explanation=f"The actual registrable domain '{u.registrable_domain}' is not an official {u.impersonated_brand} domain.",
                )
            )
        if u.homoglyph_detected:
            url_signals.append(
                RiskSignal(
                    id=f"url-{idx}-homoglyph",
                    title="Lookalike / Punycode Domain Spoofing",
                    category="deceptive_link",
                    severity="critical",
                    impact=24,
                    evidence=u.registrable_domain,
                    explanation="Contains non-ASCII or punycode characters mimicking familiar Latin letters.",
                )
            )
        if u.rdap_info.get("domain_age_days") is not None:
            age = u.rdap_info["domain_age_days"]
            if age < 30:
                url_signals.append(
                    RiskSignal(
                        id=f"url-{idx}-age",
                        title="Newly Registered Domain",
                        category="domain_intel",
                        severity="high",
                        impact=20,
                        evidence=f"Registered {age} days ago ({u.rdap_info.get('created_at')})",
                        explanation="Throwaway domains registered within the past 30 days are heavily used in live phishing campaigns.",
                    )
                )
            elif age > 1825 and not u.impersonated_brand:
                url_signals.append(
                    RiskSignal(
                        id=f"url-{idx}-established",
                        title="Long-Established Domain Registration",
                        category="trust_signal",
                        severity="positive",
                        impact=-12,
                        evidence=f"Registered {age // 365}+ years ago ({u.rdap_info.get('created_at')})",
                        explanation="Long domain history reduces the likelihood of a disposable phishing site.",
                    )
                )
        for df_i, df in enumerate(u.dom_findings[:2]):
            url_signals.append(
                RiskSignal(
                    id=f"url-{idx}-dom-{df_i}",
                    title="Live Page Forensic Red Flag",
                    category="domain_intel",
                    severity="high",
                    impact=16,
                    evidence=df,
                    explanation="Observed directly in the inspected webpage structure or redirect chain.",
                )
            )
        if u.is_shortener:
            url_signals.append(
                RiskSignal(
                    id=f"url-{idx}-short",
                    title="Masked Shortened URL",
                    category="deceptive_link",
                    severity="medium",
                    impact=12,
                    evidence=u.url,
                    explanation="Shortened links conceal the true destination domain until followed.",
                )
            )

    # Combine all signals cleanly
    advanced_signals = [s for s in (evasion_signal, crypto_signal, escalation_signal) if s is not None]
    all_signals = email_signals + advanced_signals + url_signals + text_signals

    # File QR / hidden link forensic signal
    if file_forensics and file_forensics.qr_payloads:
        all_signals.insert(
            0,
            RiskSignal(
                id="file-qr-1",
                title="QR Code Payload Extracted (Quishing Check)",
                category="deceptive_link",
                severity="medium",
                impact=10,
                evidence=", ".join(file_forensics.qr_payloads[:2]),
                explanation="Attackers embed phishing URLs in QR codes to bypass text-only link scanners.",
            ),
        )

    # Calibrated scoring fusion
    if detected_mode == "url" and url_reports:
        primary_url_score = url_reports[0].risk_score
        raw_score = 0.80 * primary_url_score + 0.20 * (ml_assessment.scam_probability * 100.0)
    else:
        ml_component = ml_assessment.scam_probability * 56.0
        pos_signal_pts = min(sum(s.impact for s in all_signals if s.impact > 0), 58)
        neg_signal_pts = sum(s.impact for s in all_signals if s.impact < 0)
        url_boost = max(0.0, (max_url_score - 35) * 0.45) if url_reports else 0.0
        raw_score = ml_component + pos_signal_pts + neg_signal_pts + url_boost

        # Guard against high-impact single-vector phishing where text is brief
        if max_url_score >= 80:
            raw_score = max(raw_score, float(max_url_score) - 4.0)
        if any(s.severity == "critical" for s in email_signals):
            raw_score = max(raw_score, 72.0)

        # Safeguard legitimate notices with strong anti-phishing markers and safe/no URLs
        has_trust = any(s.impact < 0 for s in all_signals)
        if has_trust and max_url_score < 25 and not any(s.severity in {"critical", "high"} for s in all_signals):
            raw_score = min(raw_score, 22.0)

    final_score = max(0, min(100, int(round(raw_score))))
    verdict, verdict_label = _compute_verdict(final_score)

    # Choose top archetype aligned with verdict
    if final_score < 30:
        primary_archetype = "Legitimate Communication"
    else:
        non_legit = [a for a in archetype_matches if a.archetype != "Legitimate Communication"]
        primary_archetype = non_legit[0].archetype if non_legit else "Credential Phishing"
        if detected_mode == "url" and url_reports and url_reports[0].impersonated_brand:
            primary_archetype = "Credential Phishing"

    # Confidence reflects agreement between ML and forensic signals
    dist_from_mid = abs(final_score - 50) / 50.0
    confidence = round(min(0.98, max(0.58, 0.62 + 0.34 * dist_from_mid)), 2)

    all_signals.sort(key=lambda s: abs(s.impact), reverse=True)
    summary = _compose_summary(verdict_label, final_score, primary_archetype, all_signals, url_reports)
    guidance = _build_action_guidance(verdict, primary_archetype, url_reports, all_signals)

    # Optional LLM deep synthesis
    llm_snapshot = {
        "detected_mode": detected_mode,
        "risk_score": final_score,
        "verdict": verdict_label,
        "archetype": primary_archetype,
        "top_signals": [
            {"title": s.title, "impact": s.impact, "evidence": s.evidence}
            for s in all_signals[:5]
        ],
        "urls": [
            {
                "url": u.url,
                "registrable_domain": u.registrable_domain,
                "impersonated_brand": u.impersonated_brand,
                "domain_age_days": u.rdap_info.get("domain_age_days"),
                "flags": u.flags[:4],
            }
            for u in url_reports
        ],
    }
    llm_reasoning = await synthesize_llm_reasoning(analyzed_text, llm_snapshot, req.llm_config)
    engine_mode = (
        f"Hybrid: Local ML + {llm_reasoning.provider.title()} ({llm_reasoning.model})"
        if llm_reasoning and llm_reasoning.used
        else "Local ML + Forensic Engine"
    )

    return AnalyzeResponse(
        scan_id=str(uuid.uuid4()),
        created_at=datetime.now(timezone.utc).isoformat(),
        detected_mode=detected_mode,
        risk_score=final_score,
        verdict=verdict,
        verdict_label=verdict_label,
        confidence=confidence,
        scam_archetype=primary_archetype,
        archetype_scores=archetype_matches,
        summary=summary,
        engine_mode=engine_mode,
        analyzed_text=analyzed_text,
        ml_assessment=ml_assessment,
        signals=all_signals,
        highlights=highlights,
        manipulation_tactics=manipulation_tactics,
        urls_inspected=url_reports,
        email_forensics=email_report,
        file_forensics=file_forensics,
        crypto_indicators=crypto_indicators,
        evasion_report=evasion_report,
        escalation_arc=escalation_arc,
        action_guidance=guidance,
        llm_reasoning=llm_reasoning,
    )
