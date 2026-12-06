from __future__ import annotations

import asyncio
import io
import os
import subprocess
import tempfile
from pathlib import Path

import pymupdf
import zxingcpp
from PIL import Image

from app.ml.features import extract_urls
from app.schemas import FileForensicReport

OCR_SCRIPT_PATH = Path(__file__).resolve().parent / "win_ocr.ps1"


def _extract_pdf_sync(raw_bytes: bytes) -> tuple[str, list[str]]:
    doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
    texts: list[str] = []
    uris: list[str] = []
    for page in doc:
        page_txt = page.get_text("text")
        if page_txt:
            texts.append(page_txt.strip())
        for link in page.get_links():
            uri = link.get("uri")
            if uri and uri not in uris:
                uris.append(uri)
    full_text = "\n\n".join(texts).strip()
    return full_text, uris


def _run_windows_ocr_sync(raw_bytes: bytes) -> str:
    if os.name != "nt" or not OCR_SCRIPT_PATH.exists():
        return ""
    img = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
    # Upscale small screenshots for cleaner Windows WinRT OCR recognition
    w, h = img.size
    if w < 1000 or h < 400:
        scale = 2 if max(w, h) < 1600 else 1
        img = img.resize((w * scale, h * scale), Image.Resampling.LANCZOS)

    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
        tmp_path = tmp.name
        img.save(tmp_path, format="PNG")

    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(OCR_SCRIPT_PATH),
                "-ImagePath",
                tmp_path,
            ],
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
        )
        return (proc.stdout or "").strip()
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def _decode_qr_sync(raw_bytes: bytes) -> list[str]:
    try:
        img = Image.open(io.BytesIO(raw_bytes)).convert("RGB")
        results = zxingcpp.read_barcodes(img)
        return [r.text.strip() for r in results if r.text and r.text.strip()]
    except Exception:
        return []


async def extract_file_evidence(
    filename: str,
    raw_bytes: bytes,
    client_qr_payloads: list[str] | None = None,
    vision_text: str | None = None,
) -> tuple[FileForensicReport, str, list[str], str]:
    """Extracts text, URIs, and QR payloads from EML, TXT, PDF, or Image files.
    Returns (FileForensicReport, text_for_analysis, extra_urls, detected_kind).
    """
    ext = Path(filename or "").suffix.lower()
    qr_payloads = [q.strip() for q in (client_qr_payloads or []) if q and q.strip()]
    embedded_uris: list[str] = []
    ocr_method: str | None = None

    if ext in {".eml", ".msg"}:
        decoded = raw_bytes.decode("utf-8", errors="replace")
        report = FileForensicReport(
            filename=filename,
            file_type="email_rfc822",
            extracted_text_preview=decoded[:400],
            ocr_method=None,
            qr_payloads=qr_payloads,
            embedded_uris=extract_urls(decoded),
        )
        return report, decoded, report.embedded_uris, "email"

    if ext == ".pdf":
        text, uris = await asyncio.to_thread(_extract_pdf_sync, raw_bytes)
        embedded_uris = uris
        combined = text
        if uris:
            missing_uris = [u for u in uris if u not in text]
            if missing_uris:
                combined = f"{text}\n\nEmbedded PDF Links:\n" + "\n".join(missing_uris)
        report = FileForensicReport(
            filename=filename,
            file_type="pdf_document",
            extracted_text_preview=combined[:400],
            ocr_method="pymupdf_text_and_links",
            qr_payloads=qr_payloads,
            embedded_uris=embedded_uris,
        )
        return report, combined or "\n".join(embedded_uris), embedded_uris, "file"

    if ext in {".png", ".jpg", ".jpeg", ".webp", ".bmp"}:
        backend_qr = await asyncio.to_thread(_decode_qr_sync, raw_bytes)
        for q in backend_qr:
            if q not in qr_payloads:
                qr_payloads.append(q)

        extracted_text = (vision_text or "").strip()
        if extracted_text:
            ocr_method = "llm_vision"
        else:
            extracted_text = await asyncio.to_thread(_run_windows_ocr_sync, raw_bytes)
            ocr_method = "windows_winrt_ocr" if extracted_text else ("qr_barcode_only" if qr_payloads else "image_metadata_only")

        parts = []
        if extracted_text:
            parts.append(extracted_text)
        if qr_payloads:
            parts.append("Decoded QR Code Content:\n" + "\n".join(qr_payloads))
            for qp in qr_payloads:
                for u in extract_urls(qp):
                    if u not in embedded_uris:
                        embedded_uris.append(u)
                if qp.startswith(("http://", "https://")) and qp not in embedded_uris:
                    embedded_uris.append(qp)

        for u in extract_urls(extracted_text):
            if u not in embedded_uris:
                embedded_uris.append(u)

        combined = "\n\n".join(parts).strip()
        if not combined:
            combined = f"Uploaded screenshot '{filename}' (no readable text or QR payload extracted)."

        report = FileForensicReport(
            filename=filename,
            file_type="image_screenshot",
            extracted_text_preview=combined[:400],
            ocr_method=ocr_method,
            qr_payloads=qr_payloads,
            embedded_uris=embedded_uris,
        )
        return report, combined, embedded_uris, "file"

    # Fallback: plain text / log / HTML snippet
    decoded = raw_bytes.decode("utf-8", errors="replace").strip()
    urls = extract_urls(decoded)
    report = FileForensicReport(
        filename=filename,
        file_type="text_document",
        extracted_text_preview=decoded[:400],
        ocr_method="utf8_text",
        qr_payloads=qr_payloads,
        embedded_uris=urls,
    )
    return report, decoded, urls, "file"
