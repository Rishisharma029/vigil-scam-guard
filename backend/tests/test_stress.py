import io
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import zxingcpp
from fastapi.testclient import TestClient
from PIL import Image

from app.config import settings
from app.main import app


@pytest.fixture()
def stress_client(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", tmp_path / "stress_vigil.db")
    with TestClient(app) as c:
        yield c


def test_concurrent_burst_stress_60_requests(stress_client: TestClient):
    payloads = [
        ("scam", {"content": "URGENT: Your PayPal account is limited. Verify at https://paypal-verify.top/auth", "live_lookup": False}),
        ("scam", {"content": "P\u200bay\u200bPal Alert: Send 0.1 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh immediately.", "live_lookup": False}),
        ("scam", {"content": "CEO Request: Buy 5 Apple Gift Cards ($200) and send codes confidentially. Sent from iPhone", "mode": "email", "sender": '"CEO" <ceo@gmail.com>', "live_lookup": False}),
        ("safe", {"content": "GitHub security code: 912345. Do not share this code with anyone. You can safely ignore if unexpected.", "live_lookup": False}),
        ("safe", {"content": "https://docs.python.org/3/library/hashlib.html", "mode": "url", "live_lookup": False}),
        ("scam", {"content": "https://appleid.apple.com.verify-device.icu/signin", "mode": "url", "live_lookup": False}),
    ] * 10  # 60 requests total

    def send_one(item):
        kind, body = item
        t0 = time.perf_counter()
        res = stress_client.post("/api/analyze", json=body)
        elapsed = time.perf_counter() - t0
        return kind, res.status_code, res.json() if res.status_code == 200 else res.text, elapsed

    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(send_one, payloads))
    total_time = time.perf_counter() - t_start

    latencies = sorted(r[3] for r in results)
    p95 = latencies[int(0.95 * len(latencies))]

    for kind, status, body, _ in results:
        assert status == 200, f"Stress request failed: {body}"
        if kind == "scam":
            assert body["risk_score"] >= 60, f"Missed scam under stress: {body}"
        else:
            assert body["risk_score"] <= 35, f"False positive under stress: {body}"

    hist = stress_client.get("/api/history?limit=100")
    assert hist.status_code == 200
    assert hist.json()["stats"]["total_scans"] == 60
    assert total_time < 30.0
    assert p95 < 3.0


def test_adversarial_edge_cases_ssrf_and_backtracking_safety(stress_client: TestClient):
    # Empty rejected cleanly
    assert stress_client.post("/api/analyze", json={"content": ""}).status_code == 422

    # SSRF internal targets blocked even with live_lookup=True
    for ssrf_url in (
        "http://127.0.0.1:8000/api/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:11434/api/tags",
    ):
        res = stress_client.post("/api/analyze", json={"content": ssrf_url, "mode": "url", "live_lookup": True})
        assert res.status_code == 200
        assert res.json()["urls_inspected"][0]["live_status"] == "blocked_ssrf"

    # Large 60KB benign text runs fast without ReDoS hang
    big_text = ("Your monthly cloud usage report is ready in the official AWS Console. " * 900).strip()
    t0 = time.perf_counter()
    res = stress_client.post("/api/analyze", json={"content": big_text, "live_lookup": False})
    assert res.status_code == 200
    assert (time.perf_counter() - t0) < 2.0

    # Empty upload rejected cleanly
    empty_up = stress_client.post(
        "/api/analyze-file",
        files={"file": ("empty.txt", io.BytesIO(b""), "text/plain")},
    )
    assert empty_up.status_code == 400

    # Missing history/coach scan returns 404
    assert stress_client.get("/api/history/nonexistent-id").status_code == 404
    assert stress_client.post("/api/coach", json={"scan_id": "nonexistent-id", "question": "Why?"}).status_code == 404


def test_backend_native_qr_code_decoding_without_frontend(stress_client: TestClient):
    barcode = zxingcpp.create_barcode(
        "https://paypal.com.verify-user-session.top/login",
        zxingcpp.BarcodeFormat.QRCode,
    )
    arr = zxingcpp.write_barcode_to_image(barcode, scale=5, add_quiet_zones=True)
    img = Image.fromarray(arr).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    res = stress_client.post(
        "/api/analyze-file",
        files={"file": ("parking_qr.png", io.BytesIO(buf.getvalue()), "image/png")},
        data={"live_lookup": "false", "save_history": "true"},
    )
    assert res.status_code == 200
    body = res.json()
    assert "https://paypal.com.verify-user-session.top/login" in body["file_forensics"]["qr_payloads"]
    assert body["risk_score"] >= 75
    assert body["urls_inspected"][0]["impersonated_brand"] == "Paypal"
