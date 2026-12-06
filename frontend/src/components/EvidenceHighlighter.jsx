import React from 'react'
import { AlertTriangle, CheckCircle2, Coins, ExternalLink, EyeOff, FileSearch, Globe, Lock, MailCheck, ShieldAlert } from 'lucide-react'

const HIGHLIGHT_STYLES = {
  critical: 'tone-crit border-b-2 border-red-500',
  high: 'tone-high border-b-2 border-orange-500',
  medium: 'tone-warn border-b-2 border-amber-500',
  low: 'tone-low border-b-2 border-sky-500',
  positive: 'tone-safe border-b-2 border-emerald-600',
}

function HighlightedDocument({ text, highlights, activeSignalId, onSelectSignal }) {
  if (!highlights || highlights.length === 0) {
    return (
      <pre className="whitespace-pre-wrap break-words font-sans text-[14px] leading-relaxed text-[var(--text-primary)] bg-[var(--bg-page)] p-4 rounded-[10px] border border-[var(--hairline)]">
        {text}
      </pre>
    )
  }

  const ordered = [...highlights].sort((a, b) => a.start - b.start)
  const nodes = []
  let cursor = 0

  ordered.forEach((h, idx) => {
    if (h.start > cursor) {
      nodes.push(<span key={`t-${cursor}`}>{text.slice(cursor, h.start)}</span>)
    }
    const style = HIGHLIGHT_STYLES[h.severity] || HIGHLIGHT_STYLES.medium
    const isActive = activeSignalId && activeSignalId === h.signal_id
    nodes.push(
      <button
        key={`h-${idx}-${h.start}`}
        type="button"
        onClick={() => onSelectSignal?.(h.signal_id)}
        title={`${h.label} — click to inspect evidence`}
        className={`inline text-left px-1 py-0.5 rounded-[4px] transition-colors cursor-pointer ${style} ${
          isActive ? 'ring-2 ring-[#1d4ed8]' : ''
        }`}
      >
        <span>{text.slice(h.start, h.end)}</span>
        <sup className="ml-1 font-mono text-[10px] opacity-80">[{idx + 1}]</sup>
      </button>
    )
    cursor = Math.max(cursor, h.end)
  })

  if (cursor < text.length) {
    nodes.push(<span key={`t-end`}>{text.slice(cursor)}</span>)
  }

  return (
    <div className="whitespace-pre-wrap break-words font-sans text-[14px] leading-relaxed text-[var(--text-primary)] bg-[var(--bg-page)] p-4 rounded-[10px] border border-[var(--hairline)]">
      {nodes}
    </div>
  )
}

const LIVE_STATUS_LABELS = {
  inspected: 'Live verified',
  dns_unresolved: 'Unresolved DNS',
  blocked_ssrf: 'Blocked (SSRF guard)',
  unreachable: 'Host unreachable',
  skipped: 'Offline lexical scan',
}

function URLDissectorCard({ report }) {
  const ageDays = report.rdap_info?.domain_age_days
  const ageLabel =
    ageDays != null
      ? ageDays >= 365
        ? `${Math.floor(ageDays / 365)}y (${ageDays}d)`
        : `${ageDays} days`
      : 'Unavailable'

  return (
    <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
          <Globe size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
          <span>Domain anatomy</span>
          {report.impersonated_brand && (
            <span className="px-2 py-0.5 rounded-[4px] tone-crit border text-[12px]">
              Impersonates {report.impersonated_brand}
            </span>
          )}
        </div>
        <span className="font-mono text-[12px] tabular-nums text-[var(--text-secondary)]">
          URL risk {report.risk_score}/100 · {LIVE_STATUS_LABELS[report.live_status] || report.live_status}
        </span>
      </div>

      {/* Signature Moment: URL Domain Anatomy Split */}
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[12px] bg-[var(--bg-card)] p-2.5 rounded-[8px] border border-[var(--hairline)] overflow-x-auto">
        <span className="px-2 py-0.5 rounded-[4px] bg-[var(--bg-raised)] text-[var(--text-muted)]">
          {report.scheme}://
        </span>
        {report.subdomain && (
          <span
            className={`px-2 py-0.5 rounded-[4px] ${
              report.impersonated_brand
                ? 'tone-warn border'
                : 'bg-[var(--bg-raised)] text-[var(--text-secondary)]'
            }`}
            title="Subdomain prefix (attacker-controlled)"
          >
            {report.subdomain}.
          </span>
        )}
        <span
          className={`px-2 py-0.5 rounded-[4px] font-medium border ${
            report.risk_score >= 60 ? 'tone-crit' : 'tone-info'
          }`}
          title="Actual registrable owner domain"
        >
          {report.registrable_domain}
        </span>
        <span className="text-[var(--text-muted)] truncate max-w-xs">{report.path_query}</span>
      </div>

      {/* Live Infrastructure Telemetry */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-[12px]">
        <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
          <div className="text-[var(--text-muted)]">RDAP domain age</div>
          <div className="font-mono font-medium text-[var(--text-primary)] mt-0.5 tabular-nums">
            {ageLabel}
          </div>
        </div>
        <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
          <div className="text-[var(--text-muted)]">TLS certificate</div>
          <div className="font-mono font-medium text-[var(--text-primary)] mt-0.5 truncate">
            {report.tls_info?.valid
              ? report.tls_info.issuer || 'Valid TLS'
              : report.tls_info?.error
              ? 'Invalid / Failed'
              : 'Not inspected'}
          </div>
        </div>
        <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
          <div className="text-[var(--text-muted)]">DNS &amp; mail auth</div>
          <div className="font-mono font-medium text-[var(--text-primary)] mt-0.5">
            {report.dns_info?.has_a
              ? `A${report.dns_info.has_spf ? ' · SPF' : ''}${report.dns_info.has_dmarc ? ' · DMARC' : ''}`
              : report.live_status === 'inspected'
              ? 'No A record'
              : 'Not resolved'}
          </div>
        </div>
        <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
          <div className="text-[var(--text-muted)]">Web archive</div>
          <div className="font-mono font-medium text-[var(--text-primary)] mt-0.5 truncate tabular-nums">
            {report.archive_info?.has_snapshot
              ? `Seen ${report.archive_info.snapshot_timestamp}`
              : report.live_status === 'inspected'
              ? 'No snapshot'
              : 'Unavailable'}
          </div>
        </div>
        <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
          <div className="text-[var(--text-muted)]">Redirects</div>
          <div className="font-mono font-medium text-[var(--text-primary)] mt-0.5 tabular-nums">
            {report.redirect_chain?.length > 1
              ? `${report.redirect_chain.length - 1} hop(s)`
              : 'Direct'}
          </div>
        </div>
      </div>

      {report.flags?.length > 0 && (
        <ul className="space-y-1 text-[12px] text-[var(--text-secondary)]">
          {report.flags.map((f, i) => (
            <li key={i} className="flex items-start gap-2">
              <AlertTriangle size={14} strokeWidth={1.5} className="text-amber-700 shrink-0 mt-0.5" />
              <span>{f}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export default function EvidenceHighlighter({ result, activeSignalId, onSelectSignal }) {
  const email = result.email_forensics
  const file = result.file_forensics

  return (
    <section className="card-surface p-6 space-y-5 animate-enter">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-[16px] font-semibold text-[var(--text-primary)]">
            Highlighted evidence and technical trace
          </h3>
          <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
            Click any highlighted phrase to focus its forensic signal
          </p>
        </div>

        {result.highlights?.length > 0 && (
          <div className="flex flex-wrap items-center gap-3 text-[12px] text-[var(--text-muted)]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-red-200 border border-red-500" />
              Critical trap
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-amber-200 border border-amber-500" />
              Manipulation or link
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-emerald-200 border border-emerald-600" />
              Trust indicator
            </span>
          </div>
        )}
      </div>

      <HighlightedDocument
        text={result.analyzed_text}
        highlights={result.highlights}
        activeSignalId={activeSignalId}
        onSelectSignal={onSelectSignal}
      />

      {/* Unicode Filter-Evasion Alert */}
      {result.evasion_report && result.evasion_report.invisible_char_count > 0 && (
        <div className="p-3.5 rounded-[10px] tone-crit border flex items-start gap-2.5 text-[12px]">
          <EyeOff size={16} strokeWidth={1.5} className="shrink-0 mt-0.5" />
          <div>
            <span className="font-medium">
              Hidden Unicode evasion stripped ({result.evasion_report.invisible_char_count} invisible character(s)):
            </span>{' '}
            <span className="font-mono">{result.evasion_report.codepoints.join(', ')}</span>
            {result.evasion_report.bidi_override_detected && ' — BiDi text-reversal override detected'}
          </div>
        </div>
      )}

      {/* Cryptocurrency Address Checksum & Explorer */}
      {result.crypto_indicators?.length > 0 && (
        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2.5">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
            <Coins size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
            <span>Cryptocurrency destination addresses</span>
          </div>
          <div className="space-y-2">
            {result.crypto_indicators.map((c, idx) => (
              <div
                key={`${c.address}-${idx}`}
                className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)] text-[12px]"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="px-2 py-0.5 rounded-[4px] bg-[var(--bg-raised)] text-[var(--text-primary)] font-medium">
                    {c.network}
                  </span>
                  <span className="font-mono text-[var(--text-primary)] break-all">{c.address}</span>
                  {c.valid_checksum && (
                    <span className="text-[#16a34a] font-medium">Checksum valid</span>
                  )}
                </div>
                <a
                  href={c.explorer_url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-[var(--accent)] hover:underline font-medium shrink-0"
                >
                  <span>Block explorer</span>
                  <ExternalLink size={12} strokeWidth={1.5} />
                </a>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* File & QR Extraction Evidence */}
      {file && (
        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-2">
          <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
            <FileSearch size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
            <span>Extracted document evidence ({file.filename})</span>
            <span className="ml-auto font-mono text-[12px] text-[var(--text-muted)]">
              {file.ocr_method || file.file_type}
            </span>
          </div>
          {file.qr_payloads?.length > 0 && (
            <div className="text-[12px] font-mono tone-warn border rounded-[6px] p-2">
              QR payload: {file.qr_payloads.join(' | ')}
            </div>
          )}
          {file.embedded_uris?.length > 0 && (
            <div className="text-[12px] text-[var(--text-secondary)]">
              Embedded URIs found: <span className="font-mono">{file.embedded_uris.join(', ')}</span>
            </div>
          )}
        </div>
      )}

      {/* Email Header & Authentication Breakdown */}
      {email && (
        <div className="p-4 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline)] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
              <MailCheck size={16} strokeWidth={1.5} className="text-[var(--text-muted)]" />
              <span>Email header authentication</span>
            </div>
            <div className="flex flex-wrap gap-2 font-mono text-[12px]">
              {['spf', 'dkim', 'dmarc'].map((mech) => {
                const status = email[`${mech}_status`] || 'unknown'
                const pass = status === 'pass'
                const fail = status === 'fail' || status === 'softfail'
                return (
                  <span
                    key={mech}
                    className={`px-2 py-0.5 rounded-[4px] border ${
                      pass
                        ? 'tone-safe'
                        : fail
                        ? 'tone-crit'
                        : 'bg-[var(--bg-card)] border-[var(--hairline)] text-[var(--text-muted)]'
                    }`}
                  >
                    {mech.toUpperCase()}: {status}
                  </span>
                )
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[12px]">
            <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
              <div className="text-[var(--text-muted)]">From</div>
              <div className="font-mono text-[var(--text-primary)] mt-0.5 break-all">
                {email.from_display ? `"${email.from_display}" ` : ''}
                {email.from_address || 'Not provided'}
              </div>
            </div>
            <div className="p-2.5 rounded-[8px] bg-[var(--bg-card)] border border-[var(--hairline)]">
              <div className="text-[var(--text-muted)]">Reply-To / Return-Path</div>
              <div className="font-mono text-[var(--text-primary)] mt-0.5 break-all">
                {email.reply_to || email.return_path || 'Matches sender'}
              </div>
            </div>
          </div>

          {email.display_name_spoof && (
            <div className="flex items-start gap-2 text-[12px] tone-crit border p-2.5 rounded-[8px]">
              <ShieldAlert size={15} strokeWidth={1.5} className="shrink-0 mt-0.5" />
              <span>{email.display_name_spoof}</span>
            </div>
          )}

          {email.mismatched_anchor_links?.length > 0 && (
            <div className="text-[12px] tone-crit border p-2.5 rounded-[8px] space-y-1">
              <div className="font-medium">Hidden HTML link deception detected</div>
              {email.mismatched_anchor_links.map((m, i) => (
                <div key={i} className="font-mono break-all">
                  Visible: {m.display_text} → Actual: {m.actual_href}
                </div>
              ))}
            </div>
          )}

          {email.risky_attachments?.length > 0 && (
            <div className="flex items-center gap-2 text-[12px] tone-crit border p-2.5 rounded-[8px]">
              <Lock size={14} strokeWidth={1.5} />
              <span>Dangerous attachment(s): {email.risky_attachments.join(', ')}</span>
            </div>
          )}

          {!email.display_name_spoof &&
            email.spf_status === 'pass' &&
            email.dmarc_status === 'pass' && (
              <div className="flex items-center gap-2 text-[12px] text-[#16a34a]">
                <CheckCircle2 size={14} strokeWidth={1.5} />
                <span>Sender domain alignment and cryptographic checks passed</span>
              </div>
            )}
        </div>
      )}

      {/* URL Anatomy Dissector Cards */}
      {result.urls_inspected?.length > 0 && (
        <div className="space-y-3">
          {result.urls_inspected.map((u, idx) => (
            <URLDissectorCard key={`${u.url}-${idx}`} report={u} />
          ))}
        </div>
      )}
    </section>
  )
}
