from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.analyzers.advanced_forensics import answer_grounded_coach_question
from app.analyzers.engine import run_analysis_pipeline
from app.analyzers.file_analyzer import extract_file_evidence
from app.analyzers.llm_advisor import extract_image_text_with_vision, resolve_llm_config, test_llm_connection
from app.database import delete_scan, get_scan, init_db, list_scans, save_scan
from app.ml.predictor import get_model_bundle, get_model_metrics
from app.samples import CURATED_SAMPLES
from app.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    CoachRequest,
    CoachResponse,
    HistoryResponse,
    LLMConfig,
    LLMTestRequest,
    SampleScenario,
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    get_model_bundle()
    yield


app = FastAPI(
    title="Vigil — AI Scam Intelligence & Forensic Explainer",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health():
    provider, model, _, _ = resolve_llm_config(None)
    return {
        "status": "ok",
        "ml_ready": True,
        "env_llm_provider": provider,
        "env_llm_model": model or None,
    }


@app.get("/api/metrics")
async def model_metrics():
    return get_model_metrics()


@app.get("/api/samples", response_model=list[SampleScenario])
async def get_samples():
    return CURATED_SAMPLES


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_content(req: AnalyzeRequest):
    resp = await run_analysis_pipeline(req)
    if req.save_history:
        await save_scan(resp)
    return resp


@app.post("/api/analyze-file", response_model=AnalyzeResponse)
async def analyze_file(
    file: UploadFile = File(...),
    live_lookup: bool = Form(True),
    save_history: bool = Form(True),
    qr_payloads: str = Form(""),
    llm_provider: str = Form("auto"),
    llm_model: str = Form(""),
    llm_api_key: str = Form(""),
    llm_base_url: str = Form(""),
):
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File exceeds 10 MB limit.")

    llm_cfg = LLMConfig(
        provider=llm_provider if llm_provider in {"none", "auto", "gemini", "openai", "anthropic", "ollama"} else "auto",  # type: ignore[arg-type]
        model=llm_model or None,
        api_key=llm_api_key or None,
        base_url=llm_base_url or None,
    )

    filename = file.filename or "upload.txt"
    ext = Path(filename).suffix.lower()
    vision_text = None
    if ext in {".png", ".jpg", ".jpeg", ".webp", ".bmp"}:
        mime = file.content_type or ("image/jpeg" if ext in {".jpg", ".jpeg"} else f"image/{ext.lstrip('.')}")
        vision_text = await extract_image_text_with_vision(raw_bytes, mime, llm_cfg)

    qr_list = [q.strip() for q in qr_payloads.split("\n") if q.strip()]
    file_report, extracted_text, extra_urls, forced_kind = await extract_file_evidence(
        filename=filename,
        raw_bytes=raw_bytes,
        client_qr_payloads=qr_list,
        vision_text=vision_text,
    )

    req = AnalyzeRequest(
        content=extracted_text,
        mode="email" if forced_kind == "email" else "auto",
        live_lookup=live_lookup,
        save_history=save_history,
        llm_config=llm_cfg,
    )
    resp = await run_analysis_pipeline(
        req,
        file_forensics=file_report,
        extra_urls=extra_urls,
        forced_mode="email" if forced_kind == "email" else "file",
    )
    if save_history:
        await save_scan(resp)
    return resp


@app.get("/api/history", response_model=HistoryResponse)
async def get_history(limit: int = 50, verdict: str | None = None, q: str | None = None):
    items, stats = await list_scans(limit=limit, verdict_filter=verdict, query=q)
    return HistoryResponse(items=items, stats=stats)


@app.get("/api/history/{scan_id}", response_model=AnalyzeResponse)
async def get_history_detail(scan_id: str):
    item = await get_scan(scan_id)
    if not item:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return item


@app.delete("/api/history/{scan_id}")
async def delete_history_item(scan_id: str):
    removed = await delete_scan(scan_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return {"deleted": True, "scan_id": scan_id}


@app.post("/api/llm/test")
async def test_llm(req: LLMTestRequest):
    return await test_llm_connection(req.llm_config)


@app.post("/api/coach", response_model=CoachResponse)
async def forensic_coach(req: CoachRequest):
    scan = await get_scan(req.scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return await answer_grounded_coach_question(scan, req.question, req.llm_config)


# Serve built frontend SPA when available (production / single-server run)
FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.exists() and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST / "index.html")
