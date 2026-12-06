from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


InputMode = Literal["auto", "message", "email", "url"]
DetectedMode = Literal["message", "email", "url", "file"]
VerdictLevel = Literal["safe", "low_risk", "suspicious", "high_risk", "critical"]
SignalCategory = Literal[
    "urgency",
    "impersonation",
    "deceptive_link",
    "credential_trap",
    "payment_trap",
    "manipulation",
    "header_auth",
    "domain_intel",
    "content_structure",
    "trust_signal",
]
SignalSeverity = Literal["critical", "high", "medium", "low", "positive"]


class LLMConfig(BaseModel):
    provider: Literal["none", "auto", "gemini", "openai", "anthropic", "ollama"] = "auto"
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None


class AnalyzeRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=120_000)
    mode: InputMode = "auto"
    subject: Optional[str] = Field(default=None, max_length=500)
    sender: Optional[str] = Field(default=None, max_length=500)
    live_lookup: bool = True
    save_history: bool = True
    llm_config: Optional[LLMConfig] = None


class FeatureAttribution(BaseModel):
    term: str
    weight: float
    contribution: float


class ArchetypeMatch(BaseModel):
    archetype: str
    score: int


class MLAssessment(BaseModel):
    scam_probability: float
    url_probability: Optional[float] = None
    top_positive_features: list[FeatureAttribution] = Field(default_factory=list)
    top_mitigating_features: list[FeatureAttribution] = Field(default_factory=list)


class RiskSignal(BaseModel):
    id: str
    title: str
    category: SignalCategory
    severity: SignalSeverity
    impact: int
    evidence: str
    explanation: str


class TextHighlight(BaseModel):
    signal_id: str
    start: int
    end: int
    text: str
    category: SignalCategory
    severity: SignalSeverity
    label: str


class ManipulationTactic(BaseModel):
    tactic: str
    score: int
    description: str
    indicators: list[str] = Field(default_factory=list)


class URLForensicReport(BaseModel):
    url: str
    normalized_url: str
    scheme: str
    subdomain: str
    registrable_domain: str
    tld: str
    path_query: str
    risk_score: int
    ml_probability: float
    impersonated_brand: Optional[str] = None
    homoglyph_detected: bool = False
    punycode_domain: Optional[str] = None
    is_shortener: bool = False
    is_ip_literal: bool = False
    redirect_chain: list[str] = Field(default_factory=list)
    final_url: Optional[str] = None
    live_status: str = "skipped"
    dns_info: dict[str, Any] = Field(default_factory=dict)
    tls_info: dict[str, Any] = Field(default_factory=dict)
    rdap_info: dict[str, Any] = Field(default_factory=dict)
    archive_info: dict[str, Any] = Field(default_factory=dict)
    dom_findings: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)


class EmailForensicReport(BaseModel):
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    reply_to: Optional[str] = None
    return_path: Optional[str] = None
    subject: str = ""
    spf_status: str = "unknown"
    dkim_status: str = "unknown"
    dmarc_status: str = "unknown"
    display_name_spoof: Optional[str] = None
    mismatched_anchor_links: list[dict[str, str]] = Field(default_factory=list)
    risky_attachments: list[str] = Field(default_factory=list)
    received_hops: int = 0


class FileForensicReport(BaseModel):
    filename: str
    file_type: str
    extracted_text_preview: str
    ocr_method: Optional[str] = None
    qr_payloads: list[str] = Field(default_factory=list)
    embedded_uris: list[str] = Field(default_factory=list)


class ExposureTriageStep(BaseModel):
    stage: Literal["read_only", "clicked_link", "entered_credentials", "sent_money_or_remote_access"]
    title: str
    urgency: str
    steps: list[str]


class ActionGuidance(BaseModel):
    primary_recommendation: str
    do_steps: list[str]
    dont_steps: list[str]
    verification_steps: list[str]
    safe_reply_template: Optional[str] = None
    post_exposure_triage: list[ExposureTriageStep]


class LLMReasoning(BaseModel):
    provider: str
    model: str
    used: bool
    assessment: Optional[str] = None
    subtle_cues: list[str] = Field(default_factory=list)
    tailored_advice: Optional[str] = None
    error: Optional[str] = None


class CryptoIndicator(BaseModel):
    network: str
    address: str
    valid_checksum: bool
    explorer_url: str


class EvasionReport(BaseModel):
    invisible_char_count: int
    bidi_override_detected: bool
    codepoints: list[str] = Field(default_factory=list)
    deobfuscated_applied: bool = False


class EscalationStage(BaseModel):
    stage_number: int
    stage_name: str
    evidence: str
    description: str


class AnalyzeResponse(BaseModel):
    scan_id: str
    created_at: str
    detected_mode: DetectedMode
    risk_score: int
    verdict: VerdictLevel
    verdict_label: str
    confidence: float
    scam_archetype: str
    archetype_scores: list[ArchetypeMatch] = Field(default_factory=list)
    summary: str
    engine_mode: str
    analyzed_text: str
    ml_assessment: MLAssessment
    signals: list[RiskSignal] = Field(default_factory=list)
    highlights: list[TextHighlight] = Field(default_factory=list)
    manipulation_tactics: list[ManipulationTactic] = Field(default_factory=list)
    urls_inspected: list[URLForensicReport] = Field(default_factory=list)
    email_forensics: Optional[EmailForensicReport] = None
    file_forensics: Optional[FileForensicReport] = None
    crypto_indicators: list[CryptoIndicator] = Field(default_factory=list)
    evasion_report: Optional[EvasionReport] = None
    escalation_arc: list[EscalationStage] = Field(default_factory=list)
    action_guidance: ActionGuidance
    llm_reasoning: Optional[LLMReasoning] = None


class CoachRequest(BaseModel):
    scan_id: str
    question: str = Field(..., min_length=2, max_length=1000)
    llm_config: Optional[LLMConfig] = None


class CoachResponse(BaseModel):
    answer: str
    grounded_facts: list[str] = Field(default_factory=list)
    engine: str


class ScanSummaryItem(BaseModel):
    scan_id: str
    created_at: str
    detected_mode: str
    risk_score: int
    verdict: str
    verdict_label: str
    scam_archetype: str
    preview: str


class HistoryResponse(BaseModel):
    items: list[ScanSummaryItem]
    stats: dict[str, Any]


class SampleScenario(BaseModel):
    id: str
    title: str
    category: str
    mode: InputMode
    expected_risk: str
    subject: Optional[str] = None
    sender: Optional[str] = None
    content: str
    description: str


class LLMTestRequest(BaseModel):
    llm_config: LLMConfig
