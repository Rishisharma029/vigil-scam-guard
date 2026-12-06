import React, { useEffect, useState } from 'react'
import {
  Activity,
  History,
  Menu,
  Moon,
  Shield,
  SlidersHorizontal,
  Sun,
  X,
} from 'lucide-react'
import {
  analyzeContent,
  analyzeFile,
  fetchHealth,
  fetchHistoryDetail,
  fetchSamples,
} from './api'
import EvidenceHighlighter from './components/EvidenceHighlighter'
import HistoryView from './components/HistoryView'
import InputWorkbench from './components/InputWorkbench'
import ManipulationProfile from './components/ManipulationProfile'
import SafetyPlaybook from './components/SafetyPlaybook'
import SettingsModal from './components/SettingsModal'
import TelemetryView from './components/TelemetryView'
import VerdictPanel from './components/VerdictPanel'

const NAV_ITEMS = [
  { id: 'analyzer', label: 'Analyzer', icon: Shield },
  { id: 'history', label: 'Investigation log', icon: History },
  { id: 'telemetry', label: 'Model telemetry', icon: Activity },
]

export default function App() {
  const [activeTab, setActiveTab] = useState('analyzer')
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('vigil_theme') || 'light'
    } catch {
      return 'light'
    }
  })
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [samples, setSamples] = useState([])
  const [health, setHealth] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)
  const [activeSignalId, setActiveSignalId] = useState(null)
  const [llmConfig, setLlmConfig] = useState({
    provider: 'auto',
    model: '',
    api_key: '',
    base_url: '',
  })

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    try {
      localStorage.setItem('vigil_theme', theme)
    } catch {
      // ignore storage failure
    }
  }, [theme])

  useEffect(() => {
    fetchSamples().then(setSamples).catch(() => {})
    fetchHealth().then(setHealth).catch(() => {})
  }, [])

  const handleAnalyzeText = async (payload) => {
    setLoading(true)
    setError(null)
    setActiveSignalId(null)
    try {
      const data = await analyzeContent({
        ...payload,
        save_history: true,
        llm_config: llmConfig,
      })
      setResult(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleAnalyzeFile = async ({ file, liveLookup, qrPayloads }) => {
    setLoading(true)
    setError(null)
    setActiveSignalId(null)
    try {
      const formData = new FormData()
      formData.append('file', file)
      formData.append('live_lookup', String(liveLookup))
      formData.append('save_history', 'true')
      formData.append('qr_payloads', (qrPayloads || []).join('\n'))
      formData.append('llm_provider', llmConfig.provider || 'auto')
      formData.append('llm_model', llmConfig.model || '')
      formData.append('llm_api_key', llmConfig.api_key || '')
      formData.append('llm_base_url', llmConfig.base_url || '')
      const data = await analyzeFile(formData)
      setResult(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleOpenHistoricalScan = async (scanId) => {
    setLoading(true)
    setError(null)
    try {
      const data = await fetchHistoryDetail(scanId)
      setResult(data)
      setActiveTab('analyzer')
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const engineBadgeText =
    llmConfig.provider !== 'auto' && llmConfig.provider !== 'none' && (llmConfig.api_key || llmConfig.provider === 'ollama')
      ? `Hybrid: Local ML + ${llmConfig.provider}`
      : health?.env_llm_provider && health.env_llm_provider !== 'none'
      ? `Hybrid: Local ML + ${health.env_llm_provider}`
      : health?.status === 'static'
      ? 'Browser Static Forensics'
      : 'Local ML + Forensic Engine'

  const toggleTheme = () => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))

  return (
    <div className="min-h-screen flex bg-[var(--bg-page)] text-[var(--text-primary)]">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex md:w-[256px] md:flex-col md:sticky md:top-0 md:h-screen shrink-0 bg-[var(--bg-sidebar)] border-r border-[var(--hairline)] p-4 justify-between">
        <div className="space-y-6">
          <div className="flex items-center gap-2.5 px-2 pt-1">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 2.5L4 6v5.5c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V6l-8-3.5z"
                stroke="currentColor"
                strokeWidth="1.75"
                strokeLinejoin="round"
              />
              <circle cx="12" cy="11.5" r="2.75" stroke="var(--accent)" strokeWidth="1.75" />
            </svg>
            <span className="text-[17px] font-semibold tracking-[-0.01em] text-[var(--text-primary)]">
              Vigil
            </span>
          </div>

          <nav className="space-y-1">
            <div className="px-2 pb-1 text-[12px] font-medium text-[var(--text-muted)]">
              Workspace
            </div>
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon
              const active = activeTab === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center gap-2.5 h-9 px-2.5 rounded-[8px] text-[14px] transition-colors cursor-pointer ${
                    active
                      ? 'bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--hairline)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]/60'
                  }`}
                >
                  <span className="w-5 flex items-center justify-center shrink-0">
                    <Icon size={17} strokeWidth={1.5} />
                  </span>
                  <span>{item.label}</span>
                </button>
              )
            })}
          </nav>
        </div>

        <div className="space-y-2 pt-4 border-t border-[var(--hairline)]">
          <div className="px-2 space-y-1 pb-1">
            <div className="text-[12px] text-[var(--text-muted)]">Active engine</div>
            <div className="flex items-center gap-2 text-[12px] font-medium text-[var(--text-primary)]">
              <span className="w-2 h-2 rounded-full bg-[#16a34a]" />
              <span className="truncate">{engineBadgeText}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={toggleTheme}
            className="w-full flex items-center gap-2.5 h-9 px-2.5 rounded-[8px] text-[13px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]/60 transition-colors cursor-pointer"
          >
            <span className="w-5 flex items-center justify-center shrink-0">
              {theme === 'dark' ? <Sun size={16} strokeWidth={1.5} /> : <Moon size={16} strokeWidth={1.5} />}
            </span>
            <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
          </button>

          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            className="w-full flex items-center gap-2.5 h-9 px-2.5 rounded-[8px] text-[13px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]/60 transition-colors cursor-pointer"
          >
            <span className="w-5 flex items-center justify-center shrink-0">
              <SlidersHorizontal size={16} strokeWidth={1.5} />
            </span>
            <span>Reasoning engine</span>
          </button>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-14 px-4 sm:px-8 border-b border-[var(--hairline)] bg-[var(--header-bg)] backdrop-blur-sm flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="md:hidden p-1.5 rounded-[6px] text-[var(--text-secondary)] hover:bg-[var(--bg-raised)]"
              aria-label="Toggle navigation"
            >
              {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
            <h1 className="text-[15px] font-medium text-[var(--text-primary)]">
              {activeTab === 'analyzer'
                ? 'Scam assessment and explainability'
                : activeTab === 'history'
                ? 'Recorded scam investigations'
                : 'Classifier performance and corpus'}
            </h1>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="hidden sm:inline-block font-mono text-[12px] text-[var(--text-muted)]">
              {engineBadgeText}
            </span>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
              title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
              className="inline-flex items-center justify-center w-8 h-8 rounded-[8px] bg-[var(--bg-raised)] border border-[var(--hairline)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              {theme === 'dark' ? <Sun size={15} strokeWidth={1.5} /> : <Moon size={15} strokeWidth={1.5} />}
            </button>
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="md:hidden inline-flex items-center gap-1.5 h-8 px-3 rounded-[8px] bg-[var(--bg-raised)] border border-[var(--hairline)] text-[12px] font-medium"
            >
              <SlidersHorizontal size={14} strokeWidth={1.5} />
              <span>Engine</span>
            </button>
          </div>
        </header>

        {/* Mobile Drawer Nav */}
        {mobileMenuOpen && (
          <div className="md:hidden bg-[var(--bg-card)] border-b border-[var(--hairline)] px-4 py-3 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon
              const active = activeTab === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(item.id)
                    setMobileMenuOpen(false)
                  }}
                  className={`w-full flex items-center gap-2.5 h-9 px-3 rounded-[8px] text-[14px] ${
                    active ? 'bg-[var(--bg-raised)] font-medium' : 'text-[var(--text-secondary)]'
                  }`}
                >
                  <Icon size={16} strokeWidth={1.5} />
                  <span>{item.label}</span>
                </button>
              )
            })}
          </div>
        )}

        {/* Workspace Container */}
        <main className="flex-1 w-full max-w-[1440px] mx-auto px-4 sm:px-8 py-6 space-y-6">
          {error && (
            <div className="p-4 rounded-[10px] tone-crit border text-[13px]">
              {error}
            </div>
          )}

          {activeTab === 'analyzer' && (
            <>
              <InputWorkbench
                samples={samples}
                loading={loading}
                onAnalyzeText={handleAnalyzeText}
                onAnalyzeFile={handleAnalyzeFile}
              />

              {result ? (
                <div className="space-y-6">
                  <VerdictPanel result={result} />
                  <EvidenceHighlighter
                    result={result}
                    activeSignalId={activeSignalId}
                    onSelectSignal={setActiveSignalId}
                  />
                  <ManipulationProfile
                    result={result}
                    activeSignalId={activeSignalId}
                    onSelectSignal={setActiveSignalId}
                  />
                  <SafetyPlaybook
                    key={result.scan_id}
                    scanId={result.scan_id}
                    guidance={result.action_guidance}
                    llmConfig={llmConfig}
                  />
                </div>
              ) : (
                <section className="card-surface p-8 text-center space-y-2">
                  <h3 className="text-[15px] font-medium text-[var(--text-primary)]">
                    Select a test scenario above or paste suspicious content to inspect
                  </h3>
                  <p className="text-[13px] text-[var(--text-secondary)] max-w-xl mx-auto">
                    Vigil inspects text persuasion tactics, email header authentication, lookalike URL anatomy, live domain age and TLS certificates, PDF embedded links, and QR screenshots.
                  </p>
                </section>
              )}
            </>
          )}

          {activeTab === 'history' && <HistoryView onOpenScan={handleOpenHistoricalScan} />}
          {activeTab === 'telemetry' && <TelemetryView />}
        </main>
      </div>

      <SettingsModal
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        llmConfig={llmConfig}
        onSave={setLlmConfig}
      />
    </div>
  )
}
