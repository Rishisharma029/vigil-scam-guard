from __future__ import annotations

import re
from typing import Iterable

from app.ml.features import KNOWN_BRANDS, extract_urls
from app.schemas import ManipulationTactic, RiskSignal, SignalCategory, SignalSeverity, TextHighlight

TACTIC_SPECS: list[dict] = [
    {
        "tactic": "Urgency & Scarcity",
        "category": "urgency",
        "severity": "high",
        "impact": 18,
        "description": "Forces rushed action with artificial deadlines, countdowns, or imminent suspension threats so you skip verification.",
        "patterns": [
            r"\b(?:urgent|immediately|right away|act now|final notice|last warning|expires? (?:today|tonight|soon)|within \d+ (?:hours?|minutes?|hrs?)|before midnight|only \d+ (?:left|remaining|spots?|units?)|limited time|action required)\b",
            r"\baccount (?:has been |will be |was )?(?:suspended|locked|disabled|frozen|terminated|deactivated|compromised)\b",
        ],
    },
    {
        "tactic": "Authority Impersonation",
        "category": "impersonation",
        "severity": "high",
        "impact": 16,
        "description": "Borrows credibility from banks, government agencies, tech brands, or executives to compel obedience.",
        "patterns": [
            r"\b(?:irs|federal (?:cyber|enforcement|trade)|social security administration|police|arrest warrant|subpoena|court summons|fraud department|security desk|it helpdesk|managing director|ceo|microsoft certified|apple support|geek squad|customs clearance)\b",
        ],
    },
    {
        "tactic": "Fear & Coercion",
        "category": "manipulation",
        "severity": "critical",
        "impact": 22,
        "description": "Uses panic, legal threats, unauthorized transaction alarms, or blackmail to override rational judgment.",
        "patterns": [
            r"\b(?:arrest warrant|legal action|wage garnishment|asset seizure|pegasus|webcam|recorded you|browser history|all your contacts|leak(?:ed)?|unauthorized (?:purchase|transfer|debit|attempt)|hacked|breached by|trojan|spyware|virus detected)\b",
        ],
    },
    {
        "tactic": "Reward & Greed Bait",
        "category": "payment_trap",
        "severity": "high",
        "impact": 18,
        "description": "Dangles implausible prizes, guaranteed investment profits, unreal discounts, or effortless daily pay.",
        "patterns": [
            r"\b(?:congratulations|you(?:'ve| have) won|selected winner|unclaimed (?:prize|reward|inheritance|refund|stimulus)|guaranteed (?:profit|return|income|roi)|double your|\d+% (?:daily|weekly) (?:profit|return)|free airdrop|claim your (?:reward|prize|bonus|tokens?)|earn \$\d+(?:-\$\d+)?/(?:day|hour)|no experience required|no interview)\b",
        ],
    },
    {
        "tactic": "Secrecy & Channel Isolation",
        "category": "manipulation",
        "severity": "critical",
        "impact": 22,
        "description": "Pushes victims onto unmonitored chat apps, remote-desktop tools, or enforces secrecy to prevent outside warnings.",
        "patterns": [
            r"\b(?:do not tell|don't tell (?:anyone|your bank)|keep this confidential|strictly confidential|between us|stay on the (?:line|phone)|don't hang up|cannot take calls|phone speaker is broken|move to (?:telegram|whatsapp|signal)|(?:text|message|contact) (?:me|us) on (?:telegram|whatsapp)|download (?:anydesk|teamviewer|ultraviewer|rustdesk|quicksupport))\b",
        ],
    },
    {
        "tactic": "Credential & Seed-Phrase Trap",
        "category": "credential_trap",
        "severity": "critical",
        "impact": 26,
        "description": "Asks for passwords, OTP/2FA codes, SSNs, PINs, or crypto recovery seed phrases that legitimate services never request externally.",
        "patterns": [
            r"\b(?:seed phrase|recovery phrase|12-word|24-word|private key|mnemonic|verify your (?:identity|account|password|login|wallet|kyc)|confirm your (?:ssn|pin|password|card|cvv|billing|otp)|(?:6-digit|one[- ]time) (?:code|passcode|otp)|enter your (?:outlook|email)? ?password|synchronize your wallet|connect(?:ing)? your wallet)\b",
        ],
    },
    {
        "tactic": "High-Risk Payment Extraction",
        "category": "payment_trap",
        "severity": "critical",
        "impact": 24,
        "description": "Demands irreversible or untraceable payment methods like gift cards, crypto transfers, wires, or upfront release fees.",
        "patterns": [
            r"\b(?:gift ?cards?|apple card|google play cards?|steam card|target gift card|scratched codes|wire transfer|western union|moneygram|bitcoin|btc address|usdt|trc20|erc20|(?:processing|customs|redelivery|clearance|origination|notary|verification|upgrade) fee|unpaid toll|upfront deposit|new beneficiary account|new routing number)\b",
        ],
    },
    {
        "tactic": "Trust & Reciprocity Trap",
        "category": "manipulation",
        "severity": "medium",
        "impact": 14,
        "description": "Exploits politeness or social norms via 'wrong number' openers, accidental payments, or fake buyer overpayments.",
        "patterns": [
            r"\b(?:wrong number|sorry to bother you|you seem very kind|accidentally sent you|sent you \$\d+|send .* back to my new|upgrade to a business account|check your spam folder)\b",
        ],
    },
]

TRUST_PATTERNS: list[tuple[str, str, str]] = [
    (
        r"\b(?:never ask for your password|do not share this code|never send clickable links|never ask you for this code)\b",
        "Explicit anti-phishing safeguard",
        "Message explicitly reminds recipients not to share secrets or passwords.",
    ),
    (
        r"\b(?:no action is (?:needed|required)|you can safely ignore|if you didn't request this)\b",
        "Non-coercive opt-out framing",
        "Allows the recipient to ignore the notice rather than forcing urgent action.",
    ),
    (
        r"\b(?:sign in (?:directly|anytime) (?:at|via|through) (?:our official|your .* app)|call the number on the back of your card)\b",
        "Direct official-channel guidance",
        "Directs the user to open an official app or known number instead of a risky link.",
    ),
]


def _overlaps(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    s, e = span
    return any(not (e <= os or s >= oe) for os, oe in occupied)


def analyze_text_forensics(
    text: str,
    urls_in_text: Iterable[str] | None = None,
) -> tuple[list[RiskSignal], list[TextHighlight], list[ManipulationTactic], int]:
    """Extracts explainable risk signals, inline text highlights, and Cialdini manipulation profile."""
    signals: list[RiskSignal] = []
    highlights: list[TextHighlight] = []
    occupied_spans: list[tuple[int, int]] = []
    tactic_results: list[ManipulationTactic] = []
    sig_counter = 1

    # Group Cialdini manipulation scores
    cialdini_buckets: dict[str, dict] = {
        "Urgency & Scarcity": {"score": 0, "desc": "Artificial deadlines or suspension threats to block calm verification.", "indicators": []},
        "Authority Impersonation": {"score": 0, "desc": "Claims to represent a bank, government body, brand, or executive.", "indicators": []},
        "Fear & Coercion": {"score": 0, "desc": "Legal threats, blackmail, security breach panic, or financial loss alarms.", "indicators": []},
        "Reward & Greed Bait": {"score": 0, "desc": "Unrealistic prizes, guaranteed yields, or effortless income promises.", "indicators": []},
        "Secrecy & Channel Isolation": {"score": 0, "desc": "Requests to keep quiet, move to Telegram/WhatsApp, or install remote tools.", "indicators": []},
        "Trust & Reciprocity Trap": {"score": 0, "desc": "Friendly 'wrong number' openers, fake accidental transfers, or social favors.", "indicators": []},
    }

    for spec in TACTIC_SPECS:
        matched_snippets: list[str] = []
        matched_spans: list[tuple[int, int, str]] = []
        for pat in spec["patterns"]:
            for m in re.finditer(pat, text, re.IGNORECASE):
                snippet = m.group(0).strip()
                if snippet and snippet.lower() not in [s.lower() for s in matched_snippets]:
                    matched_snippets.append(snippet)
                matched_spans.append((m.start(), m.end(), snippet))

        if matched_snippets:
            sig_id = f"txt-{sig_counter}"
            sig_counter += 1
            extra = min(len(matched_snippets) - 1, 2) * 4
            impact = spec["impact"] + extra
            signals.append(
                RiskSignal(
                    id=sig_id,
                    title=spec["tactic"],
                    category=spec["category"],  # type: ignore[arg-type]
                    severity=spec["severity"],  # type: ignore[arg-type]
                    impact=impact,
                    evidence=", ".join(f'"{s}"' for s in matched_snippets[:4]),
                    explanation=spec["description"],
                )
            )
            for s, e, snip in matched_spans[:4]:
                if not _overlaps((s, e), occupied_spans):
                    occupied_spans.append((s, e))
                    highlights.append(
                        TextHighlight(
                            signal_id=sig_id,
                            start=s,
                            end=e,
                            text=text[s:e],
                            category=spec["category"],  # type: ignore[arg-type]
                            severity=spec["severity"],  # type: ignore[arg-type]
                            label=spec["tactic"],
                        )
                    )

            bucket_name = spec["tactic"]
            if bucket_name in cialdini_buckets:
                cialdini_buckets[bucket_name]["score"] = min(100, 48 + len(matched_snippets) * 20)
                cialdini_buckets[bucket_name]["indicators"].extend(matched_snippets[:4])
            elif spec["tactic"] == "Credential & Seed-Phrase Trap":
                cialdini_buckets["Urgency & Scarcity"]["score"] = max(
                    cialdini_buckets["Urgency & Scarcity"]["score"], 55
                )
                cialdini_buckets["Authority Impersonation"]["score"] = max(
                    cialdini_buckets["Authority Impersonation"]["score"], 45
                )
            elif spec["tactic"] == "High-Risk Payment Extraction":
                cialdini_buckets["Fear & Coercion"]["score"] = max(
                    cialdini_buckets["Fear & Coercion"]["score"], 50
                )

    # Highlight brand mentions alongside risk context
    lower_text = text.lower()
    mentioned_brands = [b for b in KNOWN_BRANDS if re.search(rf"\b{re.escape(b)}\b", lower_text)]
    if mentioned_brands:
        cialdini_buckets["Authority Impersonation"]["score"] = max(
            cialdini_buckets["Authority Impersonation"]["score"],
            35 if signals else 15,
        )
        for b in mentioned_brands[:2]:
            if b.title() not in cialdini_buckets["Authority Impersonation"]["indicators"]:
                cialdini_buckets["Authority Impersonation"]["indicators"].append(f"Mentions {b.title()}")

    # Highlight URLs inside the text
    for u in urls_in_text or extract_urls(text):
        idx = text.find(u)
        if idx != -1 and not _overlaps((idx, idx + len(u)), occupied_spans):
            occupied_spans.append((idx, idx + len(u)))
            highlights.append(
                TextHighlight(
                    signal_id="url-inline",
                    start=idx,
                    end=idx + len(u),
                    text=text[idx : idx + len(u)],
                    category="deceptive_link",
                    severity="medium",
                    label="Embedded Link",
                )
            )

    # Check mitigating / positive trust phrases
    for pat, title, desc in TRUST_PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            sig_id = f"trust-{sig_counter}"
            sig_counter += 1
            signals.append(
                RiskSignal(
                    id=sig_id,
                    title=title,
                    category="trust_signal",
                    severity="positive",
                    impact=-10,
                    evidence=f'"{m.group(0).strip()}"',
                    explanation=desc,
                )
            )
            if not _overlaps((m.start(), m.end()), occupied_spans):
                occupied_spans.append((m.start(), m.end()))
                highlights.append(
                    TextHighlight(
                        signal_id=sig_id,
                        start=m.start(),
                        end=m.end(),
                        text=text[m.start() : m.end()],
                        category="trust_signal",
                        severity="positive",
                        label=title,
                    )
                )

    # Check remote callback phone numbers paired with billing/urgent warnings
    phones = re.findall(r"(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})", text)
    if phones and any(k in lower_text for k in ("refund", "auto-renewal", "dispute", "cancel", "virus", "fraud", "support", "invoice")):
        sig_id = f"txt-{sig_counter}"
        sig_counter += 1
        signals.append(
            RiskSignal(
                id=sig_id,
                title="Callback Phishing / Fake Support Number",
                category="impersonation",
                severity="high",
                impact=20,
                evidence=phones[0],
                explanation="Scammers plant fake toll-free phone numbers in billing/security notices to lure victims into live social engineering.",
            )
        )

    highlights.sort(key=lambda h: h.start)
    for name, data in cialdini_buckets.items():
        tactic_results.append(
            ManipulationTactic(
                tactic=name,
                score=int(data["score"]),
                description=data["desc"],
                indicators=data["indicators"][:5],
            )
        )

    heuristic_delta = sum(s.impact for s in signals)
    return signals, highlights, tactic_results, heuristic_delta
