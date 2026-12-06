import React, { useState } from 'react'
import { Ban, Check, CheckCircle2, Copy, LifeBuoy, Loader2, MessageSquare, PhoneCall, Send } from 'lucide-react'
import { askForensicCoach } from '../api'

export default function SafetyPlaybook({ scanId, guidance, llmConfig }) {
  const [selectedStage, setSelectedStage] = useState('read_only')
  const [copiedReply, setCopiedReply] = useState(false)
  const [question, setQuestion] = useState('')
  const [coachLoading, setCoachLoading] = useState(false)
  const [coachReply, setCoachReply] = useState(null)
  const [coachError, setCoachError] = useState(null)

  const activeTriage =
    guidance.post_exposure_triage?.find((t) => t.stage === selectedStage) ||
    guidance.post_exposure_triage?.[0]

  const copyReply = async () => {
    if (!guidance.safe_reply_template) return
    await navigator.clipboard.writeText(guidance.safe_reply_template)
    setCopiedReply(true)
    setTimeout(() => setCopiedReply(false), 1800)
  }

  const submitQuestion = async (qText) => {
    const trimmed = (qText || question).trim()
    if (!trimmed || !scanId) return
    setQuestion(trimmed)
    setCoachLoading(true)
    setCoachError(null)
    try {
      const res = await askForensicCoach({
        scan_id: scanId,
        question: trimmed,
        llm_config: llmConfig,
      })
      setCoachReply(res)
    } catch (err) {
      setCoachError(err.message)
    } finally {
      setCoachLoading(false)
    }
  }

  return (
    <section className="card-surface p-6 space-y-6 animate-enter">
      <div>
        <h3 className="text-[16px] font-semibold text-[var(--text-primary)]">
          Actionable defense playbook
        </h3>
        <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
          Concrete precautions, independent verification checks, and post-exposure recovery steps
        </p>
      </div>

      {/* Three Action Columns */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2.5">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[#16a34a]">
            <CheckCircle2 size={16} strokeWidth={1.5} />
            <span>What to do</span>
          </div>
          <ul className="space-y-2 text-[13px] text-[var(--text-secondary)]">
            {guidance.do_steps.map((step, i) => (
              <li key={i} className="leading-relaxed">
                {step}
              </li>
            ))}
          </ul>
        </div>

        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2.5">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[#dc2626]">
            <Ban size={16} strokeWidth={1.5} />
            <span>What to avoid</span>
          </div>
          <ul className="space-y-2 text-[13px] text-[var(--text-secondary)]">
            {guidance.dont_steps.map((step, i) => (
              <li key={i} className="leading-relaxed">
                {step}
              </li>
            ))}
          </ul>
        </div>

        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2.5">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--accent)]">
            <PhoneCall size={16} strokeWidth={1.5} />
            <span>Independent verification</span>
          </div>
          <ul className="space-y-2 text-[13px] text-[var(--text-secondary)]">
            {guidance.verification_steps.map((step, i) => (
              <li key={i} className="leading-relaxed">
                {step}
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Safe Out-of-Band Reply Script */}
      {guidance.safe_reply_template && (
        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="text-[12px] font-medium text-[var(--text-secondary)]">
              Safe verification or refusal script
            </div>
            <p className="text-[13px] font-mono text-[var(--text-primary)]">
              {guidance.safe_reply_template}
            </p>
          </div>
          <button
            type="button"
            onClick={copyReply}
            className="inline-flex items-center justify-center gap-1.5 h-9 px-3.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline-strong)] text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] shrink-0 cursor-pointer"
          >
            {copiedReply ? <Check size={14} strokeWidth={1.75} /> : <Copy size={14} strokeWidth={1.5} />}
            <span>{copiedReply ? 'Copied' : 'Copy script'}</span>
          </button>
        </div>
      )}

      {/* Interactive Post-Exposure Emergency Triage */}
      {guidance.post_exposure_triage?.length > 0 && (
        <div className="pt-4 border-t border-[var(--hairline)] space-y-3">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
            <LifeBuoy size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
            <span>Already interacted? Select what happened for immediate recovery steps</span>
          </div>

          <div className="flex flex-wrap gap-2">
            {guidance.post_exposure_triage.map((item) => {
              const active = item.stage === selectedStage
              return (
                <button
                  key={item.stage}
                  type="button"
                  onClick={() => setSelectedStage(item.stage)}
                  className={`h-9 px-3.5 rounded-[8px] text-[12px] font-medium transition-colors cursor-pointer ${
                    active
                      ? 'btn-primary'
                      : 'bg-[var(--bg-raised)] text-[var(--text-secondary)] border border-[var(--hairline)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {item.title}
                </button>
              )
            })}
          </div>

          {activeTriage && (
            <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-medium text-[var(--text-primary)]">
                  {activeTriage.title}
                </span>
                <span className="font-mono text-[12px] text-[var(--text-secondary)]">
                  Priority: {activeTriage.urgency}
                </span>
              </div>
              <ol className="list-decimal pl-5 space-y-1.5 text-[13px] text-[var(--text-secondary)]">
                {activeTriage.steps.map((s, idx) => (
                  <li key={idx} className="leading-relaxed">
                    {s}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      )}

      {/* Grounded Follow-Up Forensic Coach */}
      {scanId && (
        <div className="pt-4 border-t border-[var(--hairline)] space-y-3">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
            <MessageSquare size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
            <span>Ask about this verdict</span>
          </div>

          <div className="flex flex-wrap gap-2">
            {[
              'Why was this domain or sender flagged',
              'What if I already entered my password or OTP',
              'How can I verify this safely without risking my account',
            ].map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => submitQuestion(preset)}
                className="h-8 px-3 rounded-[6px] bg-[var(--bg-page)] hover:bg-[var(--bg-raised)] border border-[var(--hairline)] text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {preset}
              </button>
            ))}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault()
              submitQuestion(question)
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask a follow-up question grounded in this scan"
              className="flex-1 h-9 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[13px] text-[var(--text-primary)] focus:outline-none focus:border-[#1d4ed8]"
            />
            <button
              type="submit"
              disabled={coachLoading || !question.trim()}
              className="btn-primary inline-flex items-center gap-1.5 h-9 px-4 rounded-[8px] text-[12px] font-medium disabled:opacity-45 cursor-pointer"
            >
              {coachLoading ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} strokeWidth={1.5} />}
              <span>Ask</span>
            </button>
          </form>

          {coachError && (
            <div className="text-[12px] text-[#dc2626]">{coachError}</div>
          )}

          {coachReply && (
            <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2">
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                <span>Grounded forensic response</span>
                <span>{coachReply.engine}</span>
              </div>
              <p className="text-[13px] text-[var(--text-primary)] leading-relaxed">
                {coachReply.answer}
              </p>
              {coachReply.grounded_facts?.length > 0 && (
                <div className="pt-2 border-t border-[var(--hairline)] flex flex-wrap gap-2">
                  {coachReply.grounded_facts.map((fact, idx) => (
                    <span
                      key={idx}
                      className="px-2 py-0.5 rounded-[4px] bg-[var(--bg-card)] border border-[var(--hairline)] font-mono text-[11px] text-[var(--text-secondary)]"
                    >
                      {fact}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
