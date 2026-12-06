import React from 'react'
import { BrainCircuit, Cpu, ShieldAlert, TrendingDown, TrendingUp } from 'lucide-react'

const SEVERITY_BADGE = {
  critical: 'tone-crit',
  high: 'tone-high',
  medium: 'tone-warn',
  low: 'tone-low',
  positive: 'tone-safe',
}

export default function ManipulationProfile({ result, activeSignalId, onSelectSignal }) {
  const { signals, ml_assessment, manipulation_tactics, archetype_scores, llm_reasoning } = result

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 animate-enter">
      {/* Left 7 cols: Signal-by-Signal Evidence Ledger + ML Attribution */}
      <section className="lg:col-span-7 card-surface p-6 space-y-5">
        <div>
          <h3 className="text-[16px] font-semibold text-[var(--text-primary)]">
            Why this content was scored {result.risk_score}/100
          </h3>
          <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
            Each forensic signal contributes positive risk points or mitigating trust reductions
          </p>
        </div>

        {signals.length === 0 ? (
          <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] text-[13px] text-[var(--text-secondary)]">
            No strong heuristic red flags fired; verdict reflects calibrated ML linguistic baseline and domain verification.
          </div>
        ) : (
          <div className="space-y-2.5">
            {signals.map((sig) => {
              const badge = SEVERITY_BADGE[sig.severity] || SEVERITY_BADGE.medium
              const isSelected = activeSignalId === sig.id
              return (
                <div
                  key={sig.id}
                  onClick={() => onSelectSignal?.(sig.id)}
                  className={`p-3.5 rounded-[10px] border transition-colors cursor-pointer ${
                    isSelected
                      ? 'tone-info border-[var(--accent)]'
                      : 'bg-[var(--bg-page)] border-[var(--hairline)] hover:border-[var(--hairline-strong)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 rounded-[4px] border text-[11px] font-medium ${badge}`}>
                        {sig.severity === 'positive' ? 'Trust factor' : sig.severity}
                      </span>
                      <span className="text-[13px] font-medium text-[var(--text-primary)]">
                        {sig.title}
                      </span>
                    </div>
                    <span
                      className={`font-mono text-[13px] font-medium tabular-nums ${
                        sig.impact < 0 ? 'text-[#16a34a]' : 'text-[#dc2626]'
                      }`}
                    >
                      {sig.impact > 0 ? `+${sig.impact}` : sig.impact} pts
                    </span>
                  </div>

                  <div className="mt-2 font-mono text-[12px] text-[var(--text-primary)] bg-[var(--bg-card)] px-2.5 py-1.5 rounded-[6px] border border-[var(--hairline)] break-words">
                    {sig.evidence}
                  </div>
                  <p className="mt-1.5 text-[12px] text-[var(--text-secondary)] leading-relaxed">
                    {sig.explanation}
                  </p>
                </div>
              )
            })}
          </div>
        )}

        {/* ML Feature Attribution */}
        <div className="pt-4 border-t border-[var(--hairline)] space-y-3">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
            <Cpu size={15} strokeWidth={1.5} className="text-[var(--text-muted)]" />
            <span>Model phrase attribution (TF-IDF + structural ensemble)</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="p-3 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)]">
              <div className="flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-secondary)] mb-2">
                <TrendingUp size={14} strokeWidth={1.5} className="text-[#dc2626]" />
                <span>Risk-increasing tokens</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ml_assessment.top_positive_features?.length ? (
                  ml_assessment.top_positive_features.map((f) => (
                    <span
                      key={f.term}
                      className="px-2 py-0.5 rounded-[4px] tone-crit border font-mono text-[11px] tabular-nums"
                    >
                      {f.term} (+{f.contribution.toFixed(2)})
                    </span>
                  ))
                ) : (
                  <span className="text-[12px] text-[var(--text-muted)]">None prominent</span>
                )}
              </div>
            </div>

            <div className="p-3 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)]">
              <div className="flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-secondary)] mb-2">
                <TrendingDown size={14} strokeWidth={1.5} className="text-[#16a34a]" />
                <span>Benign / mitigating tokens</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ml_assessment.top_mitigating_features?.length ? (
                  ml_assessment.top_mitigating_features.map((f) => (
                    <span
                      key={f.term}
                      className="px-2 py-0.5 rounded-[4px] tone-safe border font-mono text-[11px] tabular-nums"
                    >
                      {f.term} ({f.contribution.toFixed(2)})
                    </span>
                  ))
                ) : (
                  <span className="text-[12px] text-[var(--text-muted)]">None prominent</span>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Right 5 cols: Social-Engineering Tactics + Archetype Similarity + Optional LLM */}
      <div className="lg:col-span-5 space-y-6">
        <section className="card-surface p-6 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldAlert size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
            <h3 className="text-[16px] font-semibold text-[var(--text-primary)]">
              Social-engineering profile
            </h3>
          </div>

          <div className="space-y-3.5">
            {manipulation_tactics.map((t) => {
              const barColor =
                t.score >= 70
                  ? 'bg-[#dc2626]'
                  : t.score >= 35
                  ? 'bg-[#d97706]'
                  : 'bg-[#94a3b8]'
              return (
                <div key={t.tactic} className="space-y-1">
                  <div className="flex items-center justify-between text-[13px]">
                    <span className="font-medium text-[var(--text-primary)]">{t.tactic}</span>
                    <span className="font-mono text-[12px] tabular-nums text-[var(--text-secondary)]">
                      {t.score}%
                    </span>
                  </div>
                  <div className="h-2 rounded-[4px] bg-[var(--bg-raised)] overflow-hidden">
                    <div
                      className={`h-full rounded-[4px] ${barColor}`}
                      style={{
                        width: `${Math.max(t.score, 2)}%`,
                        transition: 'width 400ms cubic-bezier(0.22, 1, 0.36, 1)',
                      }}
                    />
                  </div>
                  {t.indicators?.length > 0 && (
                    <div className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                      Triggers: {t.indicators.join(', ')}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </section>

        {/* Multi-Stage Grooming / Escalation Arc */}
        {result.escalation_arc?.length >= 3 && (
          <section className="card-surface p-6 space-y-3">
            <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
              Conversation escalation arc
            </h3>
            <p className="text-[12px] text-[var(--text-secondary)]">
              Detected multi-turn social-engineering sequence across stages
            </p>
            <ol className="space-y-2.5">
              {result.escalation_arc.map((st) => (
                <li
                  key={st.stage_number}
                  className="p-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-1"
                >
                  <div className="flex items-center gap-2 text-[12px] font-medium text-[var(--text-primary)]">
                    <span className="btn-primary px-1.5 py-0.5 rounded-[4px] font-mono text-[11px] tabular-nums">
                      {st.stage_number}
                    </span>
                    <span>{st.stage_name}</span>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--text-secondary)] truncate">
                    {st.evidence}
                  </div>
                </li>
              ))}
            </ol>
          </section>
        )}

        {/* Archetype Probability Match */}
        <section className="card-surface p-6 space-y-3">
          <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
            Closest scam archetypes
          </h3>
          <div className="space-y-2">
            {archetype_scores.map((a, idx) => (
              <div
                key={a.archetype}
                className="flex items-center justify-between px-3 py-2 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)] text-[13px]"
              >
                <span className={idx === 0 ? 'font-medium text-[var(--text-primary)]' : 'text-[var(--text-secondary)]'}>
                  {a.archetype}
                </span>
                <span className="font-mono text-[12px] tabular-nums text-[var(--text-secondary)]">
                  {a.score}%
                </span>
              </div>
            ))}
          </div>
        </section>

        {/* Optional Live LLM Synthesis */}
        {llm_reasoning && (
          <section className="card-surface p-6 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <BrainCircuit size={16} strokeWidth={1.5} className="text-[#1d4ed8]" />
                <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
                  LLM contextual synthesis
                </h3>
              </div>
              <span className="font-mono text-[11px] text-[var(--text-muted)]">
                {llm_reasoning.provider} · {llm_reasoning.model}
              </span>
            </div>

            {llm_reasoning.used ? (
              <div className="space-y-2.5 text-[13px] text-[var(--text-secondary)]">
                {llm_reasoning.assessment && (
                  <p className="text-[var(--text-primary)] leading-relaxed">
                    {llm_reasoning.assessment}
                  </p>
                )}
                {llm_reasoning.subtle_cues?.length > 0 && (
                  <ul className="list-disc pl-4 space-y-1">
                    {llm_reasoning.subtle_cues.map((c, i) => (
                      <li key={i}>{c}</li>
                    ))}
                  </ul>
                )}
                {llm_reasoning.tailored_advice && (
                  <div className="p-2.5 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)] text-[12px] text-[var(--text-primary)]">
                    {llm_reasoning.tailored_advice}
                  </div>
                )}
              </div>
            ) : (
              <p className="text-[12px] text-amber-800">
                LLM check skipped: {llm_reasoning.error}
              </p>
            )}
          </section>
        )}
      </div>
    </div>
  )
}
