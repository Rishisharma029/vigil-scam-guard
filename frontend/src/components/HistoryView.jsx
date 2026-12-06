import React, { useEffect, useState } from 'react'
import { ExternalLink, Search, Trash2 } from 'lucide-react'
import { deleteHistoryItem, fetchHistory } from '../api'

const VERDICT_PILLS = {
  safe: 'tone-safe',
  low_risk: 'tone-low',
  suspicious: 'tone-warn',
  high_risk: 'tone-high',
  critical: 'tone-crit',
}

export default function HistoryView({ onOpenScan }) {
  const [items, setItems] = useState([])
  const [stats, setStats] = useState(null)
  const [verdict, setVerdict] = useState('all')
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const load = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await fetchHistory({ verdict, q: query.trim() })
      setItems(data.items || [])
      setStats(data.stats || null)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [verdict])

  const handleDelete = async (e, scanId) => {
    e.stopPropagation()
    try {
      await deleteHistoryItem(scanId)
      load()
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <div className="space-y-6 animate-enter">
      {/* Compact Stats Row (Numbers Only per Craft Standard) */}
      {stats && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="card-surface p-5">
            <div className="text-[12px] text-[var(--text-muted)]">Total scans logged</div>
            <div className="text-[28px] font-medium tabular-nums text-[var(--text-primary)] mt-1">
              {stats.total_scans}
            </div>
          </div>
          <div className="card-surface p-5">
            <div className="text-[12px] text-[var(--text-muted)]">High &amp; critical threats</div>
            <div className="text-[28px] font-medium tabular-nums text-[#dc2626] mt-1">
              {stats.high_risk_threats}
            </div>
          </div>
          <div className="card-surface p-5">
            <div className="text-[12px] text-[var(--text-muted)]">Safe / low risk controls</div>
            <div className="text-[28px] font-medium tabular-nums text-[#16a34a] mt-1">
              {stats.safe_or_low}
            </div>
          </div>
          <div className="card-surface p-5">
            <div className="text-[12px] text-[var(--text-muted)]">Mean risk index</div>
            <div className="text-[28px] font-medium tabular-nums text-[var(--text-primary)] mt-1">
              {stats.average_risk_score}
            </div>
          </div>
        </div>
      )}

      {/* Search & Table */}
      <section className="card-surface p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-[18px] font-semibold text-[var(--text-primary)]">
              Investigation log
            </h2>
            <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
              Select any recorded inspection to restore its full forensic breakdown
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <form
              onSubmit={(e) => {
                e.preventDefault()
                load()
              }}
              className="relative"
            >
              <Search
                size={15}
                strokeWidth={1.5}
                className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
              />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search"
                className="h-9 pl-9 pr-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[13px] text-[var(--text-primary)] focus:outline-none focus:border-[#1d4ed8]"
              />
            </form>

            <select
              value={verdict}
              onChange={(e) => setVerdict(e.target.value)}
              className="h-9 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[13px] text-[var(--text-primary)] focus:outline-none"
            >
              <option value="all">All verdicts</option>
              <option value="critical">Critical</option>
              <option value="high_risk">High risk</option>
              <option value="suspicious">Suspicious</option>
              <option value="low_risk">Low risk</option>
              <option value="safe">Likely safe</option>
            </select>
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-[8px] tone-crit border text-[13px]">
            {error}
          </div>
        )}

        {loading ? (
          <div className="py-10 text-center text-[13px] text-[var(--text-muted)]">
            Loading investigation history
          </div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-[13px] text-[var(--text-muted)] bg-[var(--bg-page)] rounded-[10px] border border-[var(--hairline)]">
            No scans recorded yet for this filter
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full table-fixed text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--hairline)] text-[12px] text-[var(--text-muted)] font-medium">
                  <th className="py-2.5 pr-3 w-[134px]">Verdict</th>
                  <th className="py-2.5 pr-3 w-[56px]">Score</th>
                  <th className="py-2.5 pr-3 w-[156px]">Archetype</th>
                  <th className="py-2.5 pr-3 w-[72px] hidden lg:table-cell">Channel</th>
                  <th className="py-2.5 pr-3">Content preview</th>
                  <th className="py-2.5 w-[64px] text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--hairline)] text-[13px]">
                {items.map((item) => (
                  <tr
                    key={item.scan_id}
                    onClick={() => onOpenScan(item.scan_id)}
                    className="hover:bg-[var(--bg-page)] cursor-pointer transition-colors"
                  >
                    <td className="py-3 pr-3 whitespace-nowrap">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-[4px] border text-[11px] font-medium ${
                          VERDICT_PILLS[item.verdict] || VERDICT_PILLS.suspicious
                        }`}
                      >
                        {item.verdict_label}
                      </span>
                    </td>
                    <td className="py-3 pr-3 font-mono tabular-nums text-[var(--text-primary)]">
                      {item.risk_score}
                    </td>
                    <td className="py-3 pr-3 truncate font-medium text-[var(--text-primary)]">
                      {item.scam_archetype}
                    </td>
                    <td className="py-3 pr-3 font-mono text-[12px] text-[var(--text-muted)] hidden lg:table-cell">
                      {item.detected_mode}
                    </td>
                    <td className="py-3 pr-3 truncate text-[var(--text-secondary)]">
                      {item.preview}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            onOpenScan(item.scan_id)
                          }}
                          title="Open report"
                          className="p-1.5 rounded-[6px] text-[var(--text-secondary)] hover:text-[var(--accent)] hover:bg-[var(--bg-card)] cursor-pointer"
                        >
                          <ExternalLink size={15} strokeWidth={1.5} />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => handleDelete(e, item.scan_id)}
                          title="Delete entry"
                          className="p-1.5 rounded-[6px] text-[var(--text-muted)] hover:text-[#dc2626] hover:bg-[var(--bg-card)] cursor-pointer"
                        >
                          <Trash2 size={15} strokeWidth={1.5} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
