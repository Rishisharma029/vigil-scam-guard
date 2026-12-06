# Vigil — AI Scam Intelligence & Forensic Explainer

> Identify, explain, and counter phishing messages, fraudulent websites, fake offers, spoofed emails, quishing QR screenshots, and multi-stage social-engineering attacks — running locally out of the box with calibrated machine learning and live network forensics.

**Live Browser Demo (GitHub Pages)**: `https://rishisharma029.github.io/vigil-scam-guard/`

---

## Why Vigil Stands Out

Most scam detectors act as opaque black boxes ("87% risky") or fragile wrappers around an external LLM API key. Vigil pairs **calibrated local machine learning**, **real-time network/cryptographic infrastructure checks**, **adversarial anti-evasion countermeasures**, and **actionable victim triage** in one deterministic, inspectable platform:

- **100% Local-First Operation**: Works with zero external API keys via calibrated scikit-learn TF-IDF + structural classifiers, Windows native OCR, `zxing-cpp` QR decoding, `PyMuPDF` PDF link extraction, and SQLite WAL persistence. Optional **Gemini, OpenAI, Anthropic, or Ollama** synthesis plugs in seamlessly when configured.
- **Adversarial Filter-Evasion Countermeasures**: Detects and strips zero-width Unicode joiners (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+00AD`) and BiDi override characters (`U+202E`) before classification so obfuscated lures cannot evade scoring.
- **SSRF-Guarded Live Infrastructure Forensics**: Inspects domain anatomy (subdomain vs. registrable domain), IDN homoglyphs/punycode, DNS (`A`, `MX`, `SPF`, `DMARC`), X.509 TLS certificate issuers & age, RDAP domain registration age, Wayback Machine web archive history, redirect hops, and DOM credential-form / brand-asset hotlinking traps.
- **Email `.eml` Header & HTML Deception Parsing**: Evaluates `From` display-name spoofing, `Reply-To`/`Return-Path` misalignment, `SPF`/`DKIM`/`DMARC` failures, hidden `<a href>` anchor mismatches, and high-risk attachment extensions.
- **Cryptocurrency Address Validation & Multi-Turn Grooming Arc**: Validates Bitcoin (`bc1...` Bech32 & `1.../3...` Base58Check), Ethereum (`0x...`), and TRON (`T...` Base58Check) wallets with direct block-explorer links, and tracks 4-stage pig-butchering / social-engineering conversation escalation.
- **Explainable Evidence & Actionable Safety Playbook**: Interactive inline highlights linked by citation indices to point-impact signals, linear word-level attribution, Cialdini manipulation profiling, copyable safe refusal scripts, 4-stage *"Already interacted?"* emergency recovery triage, and a grounded follow-up forensic coach (`/api/coach`).

---

## System Architecture

```mermaid
flowchart LR
    U["User / Investigator<br/>(Text, Email .eml, URL, Screenshot, PDF)"] --> FE["React 19 + Vite UI<br/>(Light & Dark Ink Themes · jsQR)"]
    FE -->|REST JSON / Multipart| API["FastAPI Backend<br/>(app.main)"]

    subgraph Core["Forensic & ML Analysis Pipeline"]
        direction TB
        EV["Unicode Evasion Stripper<br/>(Zero-Width & BiDi Detection)"]
        FA["File & Media Extractor<br/>(PyMuPDF URIs · WinRT OCR · zxing-cpp QR)"]
        EM["RFC-822 Email Parser<br/>(SPF/DKIM/DMARC · Anchor Mismatch)"]
        ML["Calibrated scikit-learn Ensembles<br/>(Word + Char TF-IDF + Structural Features)"]
        UA["SSRF-Guarded URL Inspector<br/>(DNS · TLS X.509 · RDAP · Wayback · DOM)"]
        SE["Social Engineering & Crypto Engine<br/>(Cialdini Profile · Base58Check · Escalation Arc)"]
    end

    API --> FA
    API --> EV
    EV --> EM
    EV --> ML
    EV --> SE
    API --> UA

    ML --> FUSE["Risk Fusion & Playbook Builder<br/>(0-100 Score · Highlights · Triage)"]
    EM --> FUSE
    UA --> FUSE
    SE --> FUSE

    FUSE -->|Optional BYOK / Local| LLM["External Reasoning Advisor<br/>(Gemini · OpenAI · Anthropic · Ollama)"]
    FUSE --> DB[("SQLite WAL Store<br/>(vigil.db)")]
    API <--> DB
```

---

## Multi-Vector Inspection Flowchart

```mermaid
flowchart TD
    START([Incoming Content or File]) --> KIND{Detect Vector}
    KIND -->|Image / PDF / EML| EXTRACT["Extract Text, Embedded PDF URIs,<br/>and QR Barcodes (jsQR + zxing-cpp)"]
    KIND -->|Raw RFC-822 Email| EMAIL["Parse Headers, Auth Results,<br/>Reply-To, HTML Links & Attachments"]
    KIND -->|URL or Message| DEOBF["Detect & Strip Zero-Width / BiDi Unicode"]

    EXTRACT --> DEOBF
    EMAIL --> DEOBF

    DEOBF --> URLEXTRACT["Extract Up to 4 Unique URLs"]
    URLEXTRACT --> SSRF{"SSRF IP Guard<br/>Public IP Only?"}
    SSRF -->|Private / Loopback / Metadata| BLOCK["Mark blocked_ssrf<br/>No Outbound Request"]
    SSRF -->|Unresolved DNS| NX["Mark dns_unresolved<br/>Flag Inactive/Throwaway Host"]
    SSRF -->|Public IP| LIVE["Concurrent Live Probes:<br/>DNS + X.509 TLS + RDAP Age + Wayback + DOM"]

    DEOBF --> TEXTSCORE["Run ML Classifiers + Exact Word Attribution<br/>+ Cialdini Tactics + Crypto Checksums + Escalation Arc"]

    BLOCK --> FUSION
    NX --> FUSION
    LIVE --> FUSION
    TEXTSCORE --> FUSION["Fuse Signals into Calibrated 0-100 Verdict<br/>+ Inline Citation Highlights + Safety Playbook"]

    FUSION --> COACH["Save to SQLite & Enable<br/>Grounded Follow-Up Coach (/api/coach)"]
```

---

## Request & Grounded Coaching Sequence

```mermaid
sequenceDiagram
    actor User
    participant UI as Vigil React UI
    participant API as FastAPI Orchestrator
    participant Net as SSRF-Safe Live Inspector
    participant ML as scikit-learn + Forensics
    participant DB as SQLite (WAL)

    User->>UI: Paste message / email / URL or upload QR screenshot
    UI->>UI: Decode QR locally via jsQR (if image)
    UI->>API: POST /api/analyze (or /api/analyze-file)
    par Concurrent Forensics
        API->>ML: De-obfuscate Unicode, score ML + Cialdini + Crypto
        API->>Net: Query DNS, TLS X.509, RDAP age, Wayback & DOM
    end
    API->>DB: Persist full AnalyzeResponse (WAL mode)
    API-->>UI: Return verdict, inline highlights, domain split & playbook
    User->>UI: Ask follow-up ("What if I entered my OTP?")
    UI->>API: POST /api/coach {scan_id, question}
    API->>DB: Load grounded scan record
    API-->>UI: Return evidence-backed response & cited facts
```

---

## Benchmark & Verification Results

### 5-Fold Stratified Cross-Validation (`python -m app.ml.train`)

| Classifier | Dataset Size | Accuracy | Precision | Recall | F1 Score | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Scam Text Classifier** (Word + Char TF-IDF + 20 Structural Features) | 154 (109 scam, 45 legit controls) | 95.5% | 98.3% | 95.4% | 96.8% | 0.9828 |
| **Malicious URL Classifier** (Char n-grams + 17 Lexical/Brand Features) | 100 (50 malicious, 50 legit) | 100.0% | 100.0% | 100.0% | 100.0% | 1.0000 |
| **9-Class Scam Archetype Classifier** | 154 across 9 categories | 67.6% *(vs 11.1% baseline)* | — | — | 0.6572 (weighted) | — |

### Automated Test & Concurrency Stress Coverage (`python -m pytest -v`)

| Test Suite | Scope |
| :--- | :--- |
| `tests/test_ml.py` | Cross-validation quality gates, unseen scam vs. hard-negative separation, token attribution output |
| `tests/test_analyzers.py` | SSRF private/loopback blocks, multi-part TLD splitting, homoglyphs/punycode, RFC-822 spoofs & HTML link mismatches, highlight span alignment, PyMuPDF URI extraction, WinRT OCR, Unicode evasion, crypto checksums, escalation arc |
| `tests/test_api.py` | FastAPI lifespan health/metrics, all 8 curated benchmark scenarios, PDF upload + SQLite history lifecycle, `/api/coach` grounded Q&A |
| `tests/test_stress.py` | **60-request concurrent burst test** (10 threads, SQLite WAL contention check, latency bounds), adversarial ReDoS check (60 KB payload), SSRF enforcement on live mode, native `zxing-cpp` QR decoding without frontend |

---

## Quick Start

### 1. One-Command Launch (Windows)

```powershell
git clone https://github.com/Rishisharma029/vigil-scam-guard.git
cd vigil-scam-guard
.\start.ps1
```

Open `http://127.0.0.1:8000` in your browser.

### 2. Manual Setup (Windows / macOS / Linux)

**Backend**
```bash
cd backend
pip install -r requirements.txt
python -m app.ml.train
python -m uvicorn app.main:app --reload --port 8000
```

**Frontend (Development Hot Reload)**
```bash
cd frontend
npm install
npm run dev
```

**Run Full Test & Stress Suite**
```bash
cd backend
python -m pytest -v
```

---

## API Reference

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health status, ML readiness, configured environment LLM check |
| `GET` | `/api/metrics` | Real 5-fold cross-validation metrics and corpus distribution |
| `GET` | `/api/samples` | Curated multi-vector test scenarios and legitimate controls |
| `POST` | `/api/analyze` | Analyze message, email/headers, or URL with optional live DNS/TLS/RDAP/Wayback checks |
| `POST` | `/api/analyze-file` | Analyze uploaded `.png`/`.jpg`/`.webp` (OCR + QR), `.pdf` (text + link annotations), or `.eml` |
| `POST` | `/api/coach` | Ask follow-up questions grounded strictly in a recorded `scan_id` |
| `GET` | `/api/history` | List recorded investigations with search, verdict filters, and aggregate stats |
| `GET` | `/api/history/{scan_id}` | Restore complete forensic report for a recorded scan |
| `DELETE` | `/api/history/{scan_id}` | Remove a recorded scan from SQLite |
| `POST` | `/api/llm/test` | Verify connectivity for optional BYOK / local Ollama provider |

---

## Optional External LLM Configuration

Vigil works completely offline/locally without API keys. To add optional contextual LLM synthesis or vision OCR, copy `.env.example` to `.env` or enter session-only settings under **Reasoning engine** in the sidebar:

```env
VIGIL_GEMINI_API_KEY=
VIGIL_OPENAI_API_KEY=
VIGIL_ANTHROPIC_API_KEY=
VIGIL_OLLAMA_BASE_URL=http://localhost:11434
```

---

## Security, Governance & License

- Security architecture & vulnerability disclosure: [SECURITY.md](SECURITY.md)
- Community guidelines: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Licensed under the [MIT License](LICENSE)
