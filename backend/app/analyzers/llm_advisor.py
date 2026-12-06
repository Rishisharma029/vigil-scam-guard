from __future__ import annotations

import base64
import json
from typing import Any

import httpx

from app.config import settings
from app.schemas import LLMConfig, LLMReasoning


def resolve_llm_config(req_cfg: LLMConfig | None) -> tuple[str, str, str, str]:
    """Returns (provider, model, api_key, base_url). Provider='none' if unavailable."""
    if req_cfg and req_cfg.provider == "none":
        return "none", "", "", ""

    provider = req_cfg.provider if req_cfg else settings.default_llm_provider
    api_key = (req_cfg.api_key if req_cfg and req_cfg.api_key else "")
    model = (req_cfg.model if req_cfg and req_cfg.model else "")
    base_url = (req_cfg.base_url if req_cfg and req_cfg.base_url else "")

    if provider in {"auto", ""}:
        if api_key or settings.gemini_api_key:
            provider = "gemini"
        elif settings.openai_api_key:
            provider = "openai"
        elif settings.anthropic_api_key:
            provider = "anthropic"
        else:
            return "none", "", "", ""

    if provider == "gemini":
        key = api_key or settings.gemini_api_key
        if not key:
            return "none", "", "", ""
        return "gemini", model or settings.default_llm_model or "gemini-2.5-flash", key, base_url

    if provider == "openai":
        key = api_key or settings.openai_api_key
        if not key:
            return "none", "", "", ""
        return "openai", model or settings.default_llm_model or "gpt-4o-mini", key, base_url or "https://api.openai.com/v1"

    if provider == "anthropic":
        key = api_key or settings.anthropic_api_key
        if not key:
            return "none", "", "", ""
        return "anthropic", model or settings.default_llm_model or "claude-3-5-haiku-latest", key, base_url or "https://api.anthropic.com/v1"

    if provider == "ollama":
        return "ollama", model or settings.default_llm_model or "llama3.2", "", base_url or settings.ollama_base_url

    return "none", "", "", ""


def _parse_json_response(raw_text: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if len(lines) >= 3:
            cleaned = "\n".join(lines[1:-1]).strip()
    return json.loads(cleaned)


async def _call_gemini(prompt: str, model: str, api_key: str, image_bytes: bytes | None = None, mime_type: str = "image/png") -> str:
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    contents: list[Any] = [prompt]
    if image_bytes:
        contents.append(types.Part.from_bytes(data=image_bytes, mime_type=mime_type))
    resp = await client.aio.models.generate_content(
        model=model,
        contents=contents,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            temperature=0.1,
        ),
    )
    return resp.text or "{}"


async def _call_openai(prompt: str, model: str, api_key: str, base_url: str, image_bytes: bytes | None = None, mime_type: str = "image/png") -> str:
    content: Any = prompt
    if image_bytes:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        content = [
            {"type": "text", "text": prompt},
            {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{b64}"}},
        ]
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{base_url.rstrip('/')}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": content}],
            },
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]


async def _call_anthropic(prompt: str, model: str, api_key: str, base_url: str, image_bytes: bytes | None = None, mime_type: str = "image/png") -> str:
    content: Any = [{"type": "text", "text": prompt}]
    if image_bytes:
        b64 = base64.b64encode(image_bytes).decode("ascii")
        content.append({
            "type": "image",
            "source": {"type": "base64", "media_type": mime_type, "data": b64},
        })
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{base_url.rstrip('/')}/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": 700,
                "temperature": 0.1,
                "messages": [{"role": "user", "content": content}],
            },
        )
        resp.raise_for_status()
        return resp.json()["content"][0]["text"]


async def _call_ollama(prompt: str, model: str, base_url: str) -> str:
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{base_url.rstrip('/')}/api/chat",
            json={
                "model": model,
                "stream": False,
                "format": "json",
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"]


async def extract_image_text_with_vision(
    raw_bytes: bytes,
    mime_type: str,
    req_cfg: LLMConfig | None,
) -> str | None:
    provider, model, api_key, base_url = resolve_llm_config(req_cfg)
    if provider in {"none", "ollama"}:
        return None
    prompt = (
        "Transcribe all visible text, URLs, phone numbers, sender names, and call-to-action elements "
        "from this screenshot verbatim. Return JSON: {\"extracted_text\": \"...\"}."
    )
    try:
        if provider == "gemini":
            raw = await _call_gemini(prompt, model, api_key, raw_bytes, mime_type)
        elif provider == "openai":
            raw = await _call_openai(prompt, model, api_key, base_url, raw_bytes, mime_type)
        else:
            raw = await _call_anthropic(prompt, model, api_key, base_url, raw_bytes, mime_type)
        data = _parse_json_response(raw)
        return str(data.get("extracted_text", "")).strip() or None
    except Exception:
        return None


async def synthesize_llm_reasoning(
    analyzed_text: str,
    forensic_snapshot: dict[str, Any],
    req_cfg: LLMConfig | None,
) -> LLMReasoning | None:
    provider, model, api_key, base_url = resolve_llm_config(req_cfg)
    if provider == "none":
        return None

    prompt = (
        "You are a senior digital-scam and social-engineering analyst helping a non-technical user. "
        "Review the suspicious content and the deterministic forensic evidence below. "
        "Return strict JSON with keys:\n"
        "- \"assessment\": concise 2-3 sentence explanation of why this is risky or safe, referencing concrete details.\n"
        "- \"subtle_cues\": array of up to 4 short bullet strings noting nuanced social-engineering or contextual cues.\n"
        "- \"tailored_advice\": one concrete, calm next-step action recommendation.\n\n"
        f"Forensic Snapshot:\n{json.dumps(forensic_snapshot, indent=2)[:3000]}\n\n"
        f"Analyzed Content:\n{analyzed_text[:3500]}"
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
        return LLMReasoning(
            provider=provider,
            model=model,
            used=True,
            assessment=str(data.get("assessment", "")).strip() or None,
            subtle_cues=[str(c) for c in data.get("subtle_cues", [])[:4]],
            tailored_advice=str(data.get("tailored_advice", "")).strip() or None,
        )
    except Exception as exc:
        return LLMReasoning(
            provider=provider,
            model=model,
            used=False,
            error=str(exc)[:180],
        )


async def test_llm_connection(req_cfg: LLMConfig) -> dict[str, Any]:
    provider, model, api_key, base_url = resolve_llm_config(req_cfg)
    if provider == "none":
        return {"ok": False, "provider": "none", "message": "No LLM provider or API key configured."}
    prompt = "Respond with strict JSON: {\"status\": \"ok\"}."
    try:
        if provider == "gemini":
            await _call_gemini(prompt, model, api_key)
        elif provider == "openai":
            await _call_openai(prompt, model, api_key, base_url)
        elif provider == "anthropic":
            await _call_anthropic(prompt, model, api_key, base_url)
        elif provider == "ollama":
            await _call_ollama(prompt, model, base_url)
        return {"ok": True, "provider": provider, "model": model, "message": f"Connected to {provider} ({model})."}
    except Exception as exc:
        return {"ok": False, "provider": provider, "model": model, "message": str(exc)[:200]}
