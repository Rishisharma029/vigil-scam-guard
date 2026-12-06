import React, { useState } from 'react'
import { CheckCircle2, Loader2, X, XCircle } from 'lucide-react'
import { testLLMConnection } from '../api'

export default function SettingsModal({ open, onClose, llmConfig, onSave }) {
  const [draft, setDraft] = useState(llmConfig)
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState(null)

  if (!open) return null

  const handleTest = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      const res = await testLLMConnection(draft)
      setTestResult(res)
    } catch (err) {
      setTestResult({ ok: false, message: err.message })
    } finally {
      setTesting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4">
      <div className="card-surface w-full max-w-lg p-6 space-y-5">
        <div className="flex items-center justify-between pb-3 border-b border-[var(--hairline)]">
          <div>
            <h3 className="text-[16px] font-semibold text-[var(--text-primary)]">
              External reasoning engine
            </h3>
            <p className="text-[12px] text-[var(--text-secondary)] mt-0.5">
              Vigil runs locally with calibrated ML and network forensics. Connect a provider optionally for contextual synthesis.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-[6px] text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-raised)] cursor-pointer"
          >
            <X size={18} strokeWidth={1.5} />
          </button>
        </div>

        <div className="space-y-3.5 text-[13px]">
          <div>
            <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1">
              Provider
            </label>
            <select
              value={draft.provider}
              onChange={(e) => setDraft({ ...draft, provider: e.target.value })}
              className="w-full h-10 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[var(--text-primary)]"
            >
              <option value="auto">Auto (use environment keys if present, else local ML)</option>
              <option value="none">Local ML + Forensic Engine only</option>
              <option value="gemini">Google Gemini</option>
              <option value="openai">OpenAI / OpenAI-compatible</option>
              <option value="anthropic">Anthropic Claude</option>
              <option value="ollama">Local Ollama</option>
            </select>
          </div>

          {draft.provider !== 'none' && draft.provider !== 'auto' && (
            <>
              <div>
                <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1">
                  Model name (optional override)
                </label>
                <input
                  type="text"
                  value={draft.model || ''}
                  onChange={(e) => setDraft({ ...draft, model: e.target.value })}
                  placeholder={
                    draft.provider === 'gemini'
                      ? 'gemini-2.5-flash'
                      : draft.provider === 'openai'
                      ? 'gpt-4o-mini'
                      : draft.provider === 'anthropic'
                      ? 'claude-3-5-haiku-latest'
                      : 'llama3.2'
                  }
                  className="w-full h-10 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] font-mono text-[12px]"
                />
              </div>

              {draft.provider !== 'ollama' ? (
                <div>
                  <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1">
                    API key (kept in browser session only)
                  </label>
                  <input
                    type="password"
                    value={draft.api_key || ''}
                    onChange={(e) => setDraft({ ...draft, api_key: e.target.value })}
                    placeholder="Paste API key"
                    className="w-full h-10 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] font-mono text-[12px]"
                  />
                </div>
              ) : (
                <div>
                  <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1">
                    Ollama endpoint
                  </label>
                  <input
                    type="text"
                    value={draft.base_url || 'http://localhost:11434'}
                    onChange={(e) => setDraft({ ...draft, base_url: e.target.value })}
                    className="w-full h-10 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] font-mono text-[12px]"
                  />
                </div>
              )}
            </>
          )}

          {testResult && (
            <div
              className={`flex items-center gap-2 p-3 rounded-[8px] border text-[12px] ${
                testResult.ok ? 'tone-safe' : 'tone-crit'
              }`}
            >
              {testResult.ok ? <CheckCircle2 size={15} /> : <XCircle size={15} />}
              <span>{testResult.message}</span>
            </div>
          )}
        </div>

        <div className="flex items-center justify-between pt-3 border-t border-[var(--hairline)]">
          <button
            type="button"
            onClick={handleTest}
            disabled={testing}
            className="inline-flex items-center gap-2 h-9 px-3.5 rounded-[8px] bg-[var(--bg-raised)] border border-[var(--hairline)] text-[12px] font-medium text-[var(--text-primary)] cursor-pointer"
          >
            {testing && <Loader2 size={14} className="animate-spin" />}
            <span>Test connection</span>
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="h-9 px-4 rounded-[8px] border border-[var(--hairline)] text-[12px] font-medium text-[var(--text-secondary)] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => {
                onSave(draft)
                onClose()
              }}
              className="btn-primary h-9 px-4 rounded-[8px] text-[12px] font-medium cursor-pointer"
            >
              Save settings
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
