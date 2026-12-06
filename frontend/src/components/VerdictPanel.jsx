import React, { useState } from 'react'
import { Check, Copy, Download, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react'

const VERDICT_THEME = {
  safe: {
    ring: '#15803d',
    tone: 'tone-safe',
    icon: ShieldCheck,
  },
  low_risk: {
    ring: '#0369a1',
    tone: 'tone-low',
    icon: ShieldCheck,
  },
  suspicious: {
    ring: '#b45309',
    tone: 'tone-warn',
    icon: ShieldQuestion,
  },
  high_risk: {
    ring: '#c2410c',
    tone: 'tone-high',
    icon: ShieldAlert,
  },
  critical: {
    ring: '#dc2626',
    tone: 'tone-crit',
    icon: ShieldAlert,
  },
}

function RiskGauge({ score, color }) {
  const radius = 44
  const circumference = 2 * Math.PI * radius
  const progress = Math.max(0, Math.min(100, score)) / 100
  const dashOffset = circumference * (1 - progress)

  return (
    <div className="relative w-28 h-28 flex items-center justify-center shrink-0">
      <svg className="w-28 h-28 -rotate-90" viewBox="0 0 108 108" aria-label={`Risk score ${score} out of 100`}>
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          stroke="var(--hairline)"
          strokeWidth="9"
        />
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: 'stroke-dashoffset 500ms cubic-bezier(0.22, 1, 0.36, 1)' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-[28px] leading-none font-medium tabular-nums text-[var(--text-primary)]">
          {score}
        </span>
        <span className="text-[11px] font-mono text-[var(--text-muted)] mt-1">
          / 100
        </span>
      </div>
    </div>
  )
}

function buildMarkdownReport(result) {
  const lines = [
    `# Vigil Forensic Report — ${result.verdict_label} (${result.risk_score}/100)`,
    `- **Scan ID**: ${result.scan_id}`,
    `- **Detected Mode**: ${result.detected_mode}`,
    `- **Archetype**: ${result.scam_archetype}`,
    `- **Confidence**: ${Math.round(result.confidence * 100)}%`,
    `- **Engine**: ${result.engine_mode}`,
    ``,
    `## Summary`,
    result.summary,
    ``,
    `## Key Forensic Signals`,
    ...result.signals.slice(0, 8).map(
      (s) => `- **${s.title}** (${s.impact >= 0 ? `+${s.impact}` : s.impact}): ${s.evidence} — ${s.explanation}`
    ),
    ``,
    `## Recommended Action`,
    result.action_guidance.primary_recommendation,
    ...result.action_guidance.do_steps.map((d) => `- Do: ${d}`),
    ...result.action_guidance.dont_steps.map((d) => `- Avoid: ${d}`),
  ]
  return lines.join('\n')
}

export default function VerdictPanel({ result }) {
  const [copied, setCopied] = useState(false)
  const theme = VERDICT_THEME[result.verdict] || VERDICT_THEME.suspicious
  const Icon = theme.icon

  const handleCopyMarkdown = async () => {
    await navigator.clipboard.writeText(buildMarkdownReport(result))
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `vigil-report-${result.scan_id.slice(0, 8)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <section className="card-surface p-6 animate-enter">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="flex items-start sm:items-center gap-5">
          <RiskGauge score={result.risk_score} color={theme.ring} />

          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[6px] border text-[13px] font-medium ${theme.tone}`}
              >
                <Icon size={15} strokeWidth={1.75} />
                <span>{result.verdict_label}</span>
              </span>

              <span className="px-2.5 py-1 rounded-[6px] bg-[var(--bg-raised)] border border-[var(--hairline)] text-[12px] font-medium text-[var(--text-primary)]">
                {result.scam_archetype}
              </span>

              <span className="text-[12px] font-mono text-[var(--text-muted)] tabular-nums">
                {Math.round(result.confidence * 100)}% confidence
              </span>
            </div>

            <p className="text-[14px] text-[var(--text-primary)] max-w-3xl leading-relaxed">
              {result.summary}
            </p>

            <div className="flex flex-wrap items-center gap-3 text-[12px] text-[var(--text-muted)] font-mono">
              <span>Channel: {result.detected_mode}</span>
              <span>·</span>
              <span>Engine: {result.engine_mode}</span>
              <span>·</span>
              <span className="tabular-nums">
                Classifier likelihood: {Math.round(result.ml_assessment.scam_probability * 100)}%
              </span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap lg:flex-col items-stretch sm:items-center lg:items-end gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex items-center justify-center gap-2 h-9 px-3.5 rounded-[8px] bg-[var(--bg-raised)] border border-[var(--hairline)] text-[12px] font-medium text-[var(--text-primary)] hover:border-[var(--hairline-strong)] cursor-pointer"
          >
            {copied ? <Check size={14} strokeWidth={1.75} /> : <Copy size={14} strokeWidth={1.5} />}
            <span>{copied ? 'Copied summary' : 'Copy report'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center justify-center gap-2 h-9 px-3.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)] text-[12px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--hairline-strong)] cursor-pointer"
          >
            <Download size={14} strokeWidth={1.5} />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Top Actionable Decision Banner */}
      <div className={`mt-5 p-4 rounded-[10px] border ${theme.tone}`}>
        <div className="text-[12px] font-medium opacity-80 mb-1">
          Recommended decision
        </div>
        <p className="text-[14px] font-medium">
          {result.action_guidance.primary_recommendation}
        </p>
      </div>
    </section>
  )
}
