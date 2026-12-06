import io
from pathlib import Path

import pymupdf
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", tmp_path / "test_vigil.db")
    with TestClient(app) as c:
        yield c


def test_health_and_metrics(client: TestClient):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["ml_ready"] is True

    m = client.get("/api/metrics")
    assert m.status_code == 200
    assert "text_classifier_cv5" in m.json()


def test_all_curated_samples_score_accurately(client: TestClient):
    samples_resp = client.get("/api/samples")
    assert samples_resp.status_code == 200
    samples = samples_resp.json()
    assert len(samples) >= 7

    for sample in samples:
        res = client.post(
            "/api/analyze",
            json={
                "content": sample["content"],
                "mode": sample["mode"],
                "sender": sample.get("sender"),
                "subject": sample.get("subject"),
                "live_lookup": False,
                "save_history": True,
            },
        )
        assert res.status_code == 200
        body = res.json()
        if "Safe" in sample["expected_risk"]:
            assert body["risk_score"] <= 35, f"False positive on {sample['id']}: {body['risk_score']}"
        else:
            assert body["risk_score"] >= 60, f"Missed scam on {sample['id']}: {body['risk_score']}"
        assert body["action_guidance"]["primary_recommendation"]
        assert len(body["action_guidance"]["post_exposure_triage"]) == 4


def test_file_upload_pdf_and_history_lifecycle(client: TestClient):
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "URGENT Coinbase Notice: Enter your 12-word seed phrase now.")
    page.insert_link(
        {
            "kind": pymupdf.LINK_URI,
            "from": pymupdf.Rect(72, 90, 260, 120),
            "uri": "https://coinbase-wallet-sync.top/seed",
        }
    )
    pdf_bytes = doc.tobytes()

    upload_resp = client.post(
        "/api/analyze-file",
        files={"file": ("notice.pdf", io.BytesIO(pdf_bytes), "application/pdf")},
        data={"live_lookup": "false", "save_history": "true"},
    )
    assert upload_resp.status_code == 200
    scan = upload_resp.json()
    assert scan["risk_score"] >= 65
    assert scan["file_forensics"]["filename"] == "notice.pdf"
    scan_id = scan["scan_id"]

    hist = client.get("/api/history")
    assert hist.status_code == 200
    assert any(item["scan_id"] == scan_id for item in hist.json()["items"])

    detail = client.get(f"/api/history/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["scan_id"] == scan_id

    coach = client.post(
        "/api/coach",
        json={
            "scan_id": scan_id,
            "question": "Why was this domain flagged and what if I entered my seed phrase?",
        },
    )
    assert coach.status_code == 200
    assert len(coach.json()["grounded_facts"]) >= 2
    assert "coinbase-wallet-sync.top" in coach.json()["answer"] or "seed" in coach.json()["answer"].lower()

    deleted = client.delete(f"/api/history/{scan_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True

    missing = client.get(f"/api/history/{scan_id}")
    assert missing.status_code == 404
