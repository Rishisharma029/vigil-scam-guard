import React, { useEffect, useState } from 'react'
import { fetchMetrics } from '../api'

export default function TelemetryView() {
  const [metrics, setMetrics] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    fetchMetrics()
      .then(setMetrics)
      .catch((err) => setError(err.message))
  }, [])

  if (error) {
    return (
      <div className="card-surface p-6 text-[13px] tone-crit border">
        {error}
      </div>
    )
  }

  if (!metrics) {
    return (
      <div className="card-surface p-8 text-center text-[13px] text-[var(--text-muted)]">
        Loading cross-validation telemetry
      </div>
    )
  }

  const textCv = metrics.text_classifier_cv5 || {}
  const urlCv = metrics.url_classifier_cv5 || {}
  const archCv = metrics.archetype_classifier_cv5 || {}
  const dist = metrics.dataset?.archetype_distribution || {}
  const maxCount = Math.max(...Object.values(dist), 1)

  return (
    <div className="space-y-6 animate-enter">
      {/* Top Benchmarks */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="card-surface p-5">
          <div className="text-[12px] text-[var(--text-muted)]">Text scam ROC-AUC (5-fold CV)</div>
          <div className="text-[28px] font-medium tabular-nums text-[var(--text-primary)] mt-1">
            {((textCv.roc_auc || 0) * 100).toFixed(1)}%
          </div>
        </div>
        <div className="card-surface p-5">
          <div className="text-[12px] text-[var(--text-muted)]">Text F1 score (5-fold CV)</div>
          <div className="text-[28px] font-medium tabular-nums text-[var(--text-primary)] mt-1">
            {((textCv.f1 || 0) * 100).toFixed(1)}%
          </div>
        </div>
        <div className="card-surface p-5">
          <div className="text-[12px] text-[var(--text-muted)]">URL classifier ROC-AUC</div>
          <div className="text-[28px] font-medium tabular-nums text-[var(--text-primary)] mt-1">
            {((urlCv.roc_auc || 0) * 100).toFixed(1)}%
          </div>
        </div>
        <div className="card-surface p-5">
          <div className="text-[12px] text-[var(--text-muted)]">Labeled corpus size</div>
          <div className="text-[28px] font-medium tabular-nums text-[var(--text-primary)] mt-1">
            {(metrics.dataset?.text_samples || 0) + (metrics.dataset?.url_samples || 0)}
          </div>
        </div>
      </div>

      {/* Main Chart + Specs */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-8 card-surface p-6 space-y-4">
          <div>
            <h2 className="text-[16px] font-semibold text-[var(--text-primary)]">
              Training corpus distribution by scam archetype
            </h2>
            <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
              Balanced multi-class examples plus hard-negative legitimate notices to limit false alarms
            </p>
          </div>

          <div className="space-y-3 pt-2">
            {Object.entries(dist).map(([name, count]) => {
              const pct = Math.round((count / maxCount) * 100)
              const isLegit = name === 'Legitimate Communication'
              return (
                <div key={name} className="space-y-1">
                  <div className="flex items-center justify-between text-[13px]">
                    <span className="text-[var(--text-primary)] font-medium">{name}</span>
                    <span className="font-mono text-[12px] tabular-nums text-[var(--text-secondary)]">
                      {count} samples
                    </span>
                  </div>
                  <div className="h-2.5 rounded-[4px] bg-[var(--bg-raised)] overflow-hidden">
                    <div
                      className={`h-full rounded-[4px] ${isLegit ? 'bg-[#16a34a]' : 'bg-[#1d4ed8]'}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </section>

        <section className="lg:col-span-4 card-surface p-6 space-y-4">
          <h3 className="text-[16px] font-semibold text-[var(--text-primary)]">
            Pipeline architecture
          </h3>
          <dl className="space-y-3 text-[13px]">
            <div className="p-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)]">
              <dt className="text-[12px] text-[var(--text-muted)]">Text model precision / recall</dt>
              <dd className="font-mono font-medium text-[var(--text-primary)] mt-1 tabular-nums">
                {((textCv.precision || 0) * 100).toFixed(1)}% / {((textCv.recall || 0) * 100).toFixed(1)}%
              </dd>
            </div>
            <div className="p-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)]">
              <dt className="text-[12px] text-[var(--text-muted)]">9-class archetype CV accuracy</dt>
              <dd className="font-mono font-medium text-[var(--text-primary)] mt-1 tabular-nums">
                {((archCv.accuracy || 0) * 100).toFixed(1)}% (baseline 11.1%)
              </dd>
            </div>
            <div className="p-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)]">
              <dt className="text-[12px] text-[var(--text-muted)]">URL forensic stack</dt>
              <dd className="text-[12px] text-[var(--text-secondary)] mt-1 leading-relaxed">
                Char n-gram + 17 lexical signals fused with live DNS (SPF/DMARC), X.509 TLS, RDAP age, and SSRF-guarded DOM inspection.
              </dd>
            </div>
            <div className="p-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline)]">
              <dt className="text-[12px] text-[var(--text-muted)]">Last trained</dt>
              <dd className="font-mono text-[12px] text-[var(--text-secondary)] mt-1 break-all">
                {metrics.trained_at}
              </dd>
            </div>
          </dl>
        </section>
      </div>
    </div>
  )
}
