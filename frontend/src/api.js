import {
  STATIC_METRICS,
  STATIC_SAMPLES,
  deleteStaticHistoryItem,
  getStaticHistory,
  getStaticHistoryItem,
  runStaticBrowserAnalysis,
} from './staticFallback';

const API_BASE = '/api';

let backendAvailable = null;

async function checkBackend() {
  if (backendAvailable !== null) return backendAvailable;
  try {
    const res = await fetch(`${API_BASE}/health`);
    const ct = res.headers.get('content-type') || '';
    backendAvailable = res.ok && ct.includes('application/json');
  } catch {
    backendAvailable = false;
  }
  return backendAvailable;
}

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  const ct = res.headers.get('content-type') || '';
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    if (ct.includes('application/json')) {
      try {
        const err = await res.json();
        detail = err.detail || detail;
      } catch {
        // ignore
      }
    }
    throw new Error(detail);
  }
  if (!ct.includes('application/json')) {
    throw new Error('Backend API unavailable');
  }
  return res.json();
}

export async function fetchHealth() {
  if (!(await checkBackend())) {
    return { status: 'static', ml_ready: false, env_llm_provider: 'none' };
  }
  return request('/health');
}

export async function fetchSamples() {
  if (!(await checkBackend())) return STATIC_SAMPLES;
  return request('/samples');
}

export async function fetchMetrics() {
  if (!(await checkBackend())) return STATIC_METRICS;
  return request('/metrics');
}

export async function analyzeContent(payload) {
  if (!(await checkBackend())) return runStaticBrowserAnalysis(payload);
  return request('/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export async function analyzeFile(formData) {
  if (!(await checkBackend())) {
    const qrText = formData.get('qr_payloads') || '';
    const file = formData.get('file');
    const textContent = qrText
      ? `Decoded QR Code Content:\n${qrText}`
      : file?.name
      ? `Uploaded file: ${file.name}. Run the local FastAPI backend for full PDF and OCR extraction.`
      : '';
    return runStaticBrowserAnalysis({ content: textContent, mode: 'auto', save_history: true });
  }
  return request('/analyze-file', {
    method: 'POST',
    body: formData,
  });
}

export async function fetchHistory(params = {}) {
  if (!(await checkBackend())) return getStaticHistory(params);
  const qs = new URLSearchParams();
  if (params.verdict && params.verdict !== 'all') qs.set('verdict', params.verdict);
  if (params.q) qs.set('q', params.q);
  if (params.limit) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return request(`/history${suffix}`);
}

export async function fetchHistoryDetail(scanId) {
  if (!(await checkBackend())) {
    const item = getStaticHistoryItem(scanId);
    if (!item) throw new Error('Scan record not found.');
    return item;
  }
  return request(`/history/${encodeURIComponent(scanId)}`);
}

export async function deleteHistoryItem(scanId) {
  if (!(await checkBackend())) return deleteStaticHistoryItem(scanId);
  return request(`/history/${encodeURIComponent(scanId)}`, { method: 'DELETE' });
}

export async function testLLMConnection(llmConfig) {
  if (!(await checkBackend())) {
    return { ok: false, message: 'Connect the local Python backend to test live LLM providers.' };
  }
  return request('/llm/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ llm_config: llmConfig }),
  });
}

export async function askForensicCoach(payload) {
  if (!(await checkBackend())) {
    const item = getStaticHistoryItem(payload.scan_id);
    return {
      answer: item
        ? `${item.summary} Primary recommendation: ${item.action_guidance.primary_recommendation}`
        : 'Static browser mode active. Run the local backend for interactive forensic follow-up coaching.',
      grounded_facts: item ? [`Risk score: ${item.risk_score}/100`, `Archetype: ${item.scam_archetype}`] : [],
      engine: 'Browser Static Grounding',
    };
  }
  return request('/coach', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}
