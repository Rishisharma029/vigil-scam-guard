import io
import pymupdf
import pytest
from PIL import Image, ImageDraw, ImageFont

from app.analyzers.advanced_forensics import (
    detect_escalation_arc,
    extract_crypto_indicators,
    inspect_and_strip_evasion_unicode,
)
from app.analyzers.email_analyzer import parse_and_analyze_email
from app.analyzers.file_analyzer import extract_file_evidence
from app.analyzers.text_analyzer import analyze_text_forensics
from app.analyzers.url_analyzer import inspect_url_async, is_ssrf_safe_host, split_domain_parts


def test_ssrf_guard_blocks_internal_targets():
    for target in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.10", "localhost"):
        safe, _, reason = is_ssrf_safe_host(target)
        assert not safe
        assert reason


def test_domain_splitting_handles_multipart_tlds():
    sub, reg, tld = split_domain_parts("paypal.com.verify-login.co.uk")
    assert sub == "paypal.com"
    assert reg == "verify-login.co.uk"
    assert tld == "co.uk"


@pytest.mark.asyncio
async def test_url_forensics_flags_brand_subdomain_and_homoglyph():
    rep = await inspect_url_async("https://paypal.com.verify-user-session.top/login", live_lookup=False)
    assert rep.impersonated_brand == "Paypal"
    assert rep.registrable_domain == "verify-user-session.top"
    assert rep.risk_score >= 65

    homo_rep = await inspect_url_async("https://xn--pple-43d.com/signin", live_lookup=False)
    assert homo_rep.homoglyph_detected is True
    assert homo_rep.risk_score >= 55


def test_email_analyzer_catches_spoof_auth_failure_and_html_mismatch():
    raw_eml = (
        'From: "PayPal Support" <scammer@gmail.com>\n'
        'Reply-To: collector@evil-domain.top\n'
        'Subject: Account Suspended\n'
        'Authentication-Results: mx.test; spf=fail; dkim=none; dmarc=fail\n'
        'MIME-Version: 1.0\n'
        'Content-Type: text/html; charset=utf-8\n\n'
        '<html><body><p>Click <a href="https://evil-domain.top/login">https://www.paypal.com/login</a> now.</p></body></html>'
    )
    report, body, urls, signals = parse_and_analyze_email(raw_eml)
    assert report.spf_status == "fail"
    assert report.dmarc_status == "fail"
    assert report.display_name_spoof is not None
    assert len(report.mismatched_anchor_links) == 1
    assert "https://evil-domain.top/login" in urls
    assert any(s.id == "email-html-mismatch" for s in signals)


def test_text_analyzer_produces_exact_highlight_offsets():
    msg = "URGENT: Your account is suspended. Buy $200 Apple Gift Cards and message me on Telegram."
    signals, highlights, tactics, delta = analyze_text_forensics(msg)
    assert delta > 40
    assert len(highlights) >= 3
    for h in highlights:
        assert msg[h.start : h.end] == h.text
    assert any(t.tactic == "Urgency & Scarcity" and t.score > 0 for t in tactics)


@pytest.mark.asyncio
async def test_pdf_file_analyzer_extracts_text_and_hidden_uri():
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Overdue Tax Invoice: Click below immediately to avoid penalty.")
    rect = pymupdf.Rect(72, 90, 260, 120)
    page.insert_text((72, 110), "Click here to view statement")
    page.insert_link({"kind": pymupdf.LINK_URI, "from": rect, "uri": "https://irs-refund-claim.top/auth"})
    pdf_bytes = doc.tobytes()

    report, extracted_text, uris, kind = await extract_file_evidence("invoice.pdf", pdf_bytes)
    assert kind == "file"
    assert "Overdue Tax Invoice" in extracted_text
    assert "https://irs-refund-claim.top/auth" in uris
    assert report.ocr_method == "pymupdf_text_and_links"


@pytest.mark.asyncio
async def test_image_ocr_and_qr_payload_extraction():
    img = Image.new("RGB", (760, 180), "white")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("arial.ttf", 28)
    except OSError:
        font = ImageFont.load_default()
    draw.text((24, 50), "USPS Alert: Pay $2 fee at http://usps-fee.top", fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    report, extracted_text, uris, _ = await extract_file_evidence(
        "sms_capture.png",
        buf.getvalue(),
        client_qr_payloads=["https://usps-fee.top/qr"],
    )
    assert "https://usps-fee.top/qr" in report.qr_payloads
    assert "https://usps-fee.top/qr" in uris
    assert len(extracted_text) > 10


def test_unicode_evasion_stripping_crypto_validation_and_escalation_arc():
    obfuscated = "P\u200bay\u200bPal acc\u200bount sus\u200bpended\u202e!"
    cleaned, ev_report, ev_sig = inspect_and_strip_evasion_unicode(obfuscated)
    assert cleaned == "PayPal account suspended!"
    assert ev_report is not None
    assert ev_report.invisible_char_count == 5
    assert ev_report.bidi_override_detected is True
    assert ev_sig is not None and ev_sig.severity == "critical"

    crypto_msg = (
        "Send 0.05 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh "
        "or ETH to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e immediately."
    )
    indicators, crypto_sig = extract_crypto_indicators(crypto_msg)
    assert len(indicators) == 2
    assert indicators[0].valid_checksum is True
    assert "mempool.space" in indicators[0].explorer_url
    assert crypto_sig is not None

    chat = (
        "Hi! Sorry to bother you — wrong number, you seem very kind!\n"
        "My uncle is a quant earning 18% weekly arbitrage profits.\n"
        "Let's keep this strictly confidential and move to Telegram.\n"
        "Deposit 500 USDT or share your seed phrase to begin."
    )
    arc, arc_sig = detect_escalation_arc(chat)
    assert len(arc) >= 3
    assert arc_sig is not None

