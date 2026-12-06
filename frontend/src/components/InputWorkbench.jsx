import React, { useRef, useState } from 'react'
import jsQR from 'jsqr'
import {
  FileText,
  Globe,
  ListChecks,
  Loader2,
  Mail,
  MessageSquareWarning,
  QrCode,
  ShieldCheck,
  Upload,
} from 'lucide-react'

const INPUT_MODES = [
  { id: 'auto', label: 'Auto-detect', icon: ShieldCheck },
  { id: 'message', label: 'Message or offer', icon: MessageSquareWarning },
  { id: 'email', label: 'Email and headers', icon: Mail },
  { id: 'url', label: 'Website URL', icon: Globe },
  { id: 'file', label: 'Screenshot or PDF', icon: Upload },
]

async function scanQrFromImageFile(file) {
  if (!file || !file.type.startsWith('image/')) return []
  return new Promise((resolve) => {
    const img = new Image()
    const url = URL.createObjectURL(file)
    img.onload = () => {
      try {
        const canvas = document.createElement('canvas')
        canvas.width = img.width
        canvas.height = img.height
        const ctx = canvas.getContext('2d')
        ctx.drawImage(img, 0, 0)
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height)
        const decoded = jsQR(imageData.data, imageData.width, imageData.height)
        URL.revokeObjectURL(url)
        resolve(decoded && decoded.data ? [decoded.data] : [])
      } catch {
        URL.revokeObjectURL(url)
        resolve([])
      }
    }
    img.onerror = () => {
      URL.revokeObjectURL(url)
      resolve([])
    }
    img.src = url
  })
}

export default function InputWorkbench({
  samples,
  loading,
  onAnalyzeText,
  onAnalyzeFile,
}) {
  const [mode, setMode] = useState('auto')
  const [content, setContent] = useState('')
  const [sender, setSender] = useState('')
  const [subject, setSubject] = useState('')
  const [liveLookup, setLiveLookup] = useState(true)
  const [selectedFile, setSelectedFile] = useState(null)
  const [qrPayloads, setQrPayloads] = useState([])
  const [dragOver, setDragOver] = useState(false)
  const fileInputRef = useRef(null)

  const handleSelectSample = (sample) => {
    setMode(sample.mode || 'auto')
    setContent(sample.content)
    setSender(sample.sender || '')
    setSubject(sample.subject || '')
    setSelectedFile(null)
    setQrPayloads([])
    onAnalyzeText({
      content: sample.content,
      mode: sample.mode || 'auto',
      sender: sample.sender || null,
      subject: sample.subject || null,
      live_lookup: liveLookup,
    })
  }

  const handleFilePicked = async (file) => {
    if (!file) return
    setSelectedFile(file)
    const decoded = await scanQrFromImageFile(file)
    setQrPayloads(decoded)
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    if (mode === 'file') {
      if (!selectedFile) return
      onAnalyzeFile({
        file: selectedFile,
        liveLookup,
        qrPayloads,
      })
      return
    }
    if (!content.trim()) return
    onAnalyzeText({
      content: content.trim(),
      mode,
      sender: sender.trim() || null,
      subject: subject.trim() || null,
      live_lookup: liveLookup,
    })
  }

  const placeholderByMode = {
    auto: 'Paste a suspicious SMS, WhatsApp/Telegram pitch, email with headers, fake invoice, or website URL',
    message: 'Paste an SMS, WhatsApp/Telegram message, job offer, prize claim, or chat transcript',
    email: 'Paste full raw email headers (.eml) or the email body below and add sender/subject above',
    url: 'Enter a website URL to inspect domain age, TLS certificate, redirects, and clone traps (e.g. https://example.com)',
  }

  return (
    <section className="card-surface p-6">
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[var(--hairline)]">
        <div>
          <h2 className="text-[18px] font-semibold tracking-[-0.01em] text-[var(--text-primary)]">
            Inspect suspicious content
          </h2>
          <p className="text-[13px] text-[var(--text-secondary)] mt-1">
            Analyze messages, emails, links, PDFs, or screenshots for fraud patterns and manipulation tactics
          </p>
        </div>

        <label className="inline-flex items-center gap-2 text-[13px] text-[var(--text-secondary)] select-none cursor-pointer">
          <input
            type="checkbox"
            checked={liveLookup}
            onChange={(e) => setLiveLookup(e.target.checked)}
            className="h-4 w-4 rounded border border-[var(--hairline-strong)] accent-[#1d4ed8]"
          />
          <span>Inspect live DNS, TLS and RDAP</span>
        </label>
      </div>

      {/* Mode Tabs */}
      <div className="flex flex-wrap gap-2 mt-4">
        {INPUT_MODES.map((m) => {
          const Icon = m.icon
          const active = mode === m.id
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => setMode(m.id)}
              className={`inline-flex items-center gap-2 h-9 px-3.5 rounded-[8px] text-[13px] font-medium transition-colors cursor-pointer ${
                active
                  ? 'btn-primary'
                  : 'bg-[var(--bg-raised)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] border border-[var(--hairline)]'
              }`}
            >
              <Icon size={16} strokeWidth={1.5} />
              <span>{m.label}</span>
            </button>
          )
        })}
      </div>

      <form onSubmit={handleSubmit} className="mt-4 space-y-4">
        {mode === 'email' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                Sender name and address (optional if pasting raw headers)
              </label>
              <input
                type="text"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder='"PayPal Support" <alert@gmail.com>'
                className="w-full h-10 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[13px] font-mono text-[var(--text-primary)] focus:outline-none focus:border-[#1d4ed8]"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                Subject line (optional)
              </label>
              <input
                type="text"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Urgent: Account verification required"
                className="w-full h-10 px-3 rounded-[8px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[13px] text-[var(--text-primary)] focus:outline-none focus:border-[#1d4ed8]"
              />
            </div>
          </div>
        )}

        {mode === 'file' ? (
          <div
            onDragOver={(e) => {
              e.preventDefault()
              setDragOver(true)
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault()
              setDragOver(false)
              const f = e.dataTransfer.files?.[0]
              if (f) handleFilePicked(f)
            }}
            onClick={() => fileInputRef.current?.click()}
            className={`rounded-[12px] border border-dashed p-8 text-center cursor-pointer transition-colors ${
              dragOver
                ? 'tone-info border-[var(--accent)]'
                : 'border-[var(--hairline-strong)] bg-[var(--bg-page)] hover:bg-[var(--bg-raised)]'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".png,.jpg,.jpeg,.webp,.bmp,.pdf,.eml,.txt"
              onChange={(e) => handleFilePicked(e.target.files?.[0])}
              className="hidden"
            />
            <div className="mx-auto w-10 h-10 rounded-[10px] bg-[var(--bg-card)] border border-[var(--hairline)] flex items-center justify-center text-[var(--text-secondary)] mb-3">
              <FileText size={18} strokeWidth={1.5} />
            </div>
            {selectedFile ? (
              <div className="space-y-2">
                <p className="text-[14px] font-medium text-[var(--text-primary)]">
                  {selectedFile.name}
                </p>
                <p className="text-[12px] text-[var(--text-muted)] tabular-nums">
                  {(selectedFile.size / 1024).toFixed(1)} KB ready for OCR, link extraction and risk scoring
                </p>
                {qrPayloads.length > 0 && (
                  <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-[6px] tone-warn border text-[12px] font-mono">
                    <QrCode size={14} strokeWidth={1.5} />
                    <span>QR payload decoded: {qrPayloads[0]}</span>
                  </div>
                )}
              </div>
            ) : (
              <div>
                <p className="text-[14px] font-medium text-[var(--text-primary)]">
                  Drop a screenshot, QR image, PDF invoice, or .eml file
                </p>
                <p className="text-[12px] text-[var(--text-muted)] mt-1">
                  Supports PNG, JPG, WebP, PDF, and RFC-822 EML files up to 10 MB
                </p>
              </div>
            )}
          </div>
        ) : (
          <div>
            <textarea
              rows={mode === 'url' ? 2 : 5}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={placeholderByMode[mode] || placeholderByMode.auto}
              className="w-full p-3.5 rounded-[10px] bg-[var(--bg-page)] border border-[var(--hairline-strong)] text-[14px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-[#1d4ed8] resize-y font-sans"
            />
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-[12px] text-[var(--text-muted)]">
            {mode === 'file'
              ? 'Screenshots run local OCR and QR decoding; PDFs extract embedded hidden URIs'
              : 'No data leaves your workspace unless live URL inspection or an optional LLM key is enabled'}
          </div>

          <div className="flex items-center gap-2">
            {(content || selectedFile) && (
              <button
                type="button"
                onClick={() => {
                  setContent('')
                  setSender('')
                  setSubject('')
                  setSelectedFile(null)
                  setQrPayloads([])
                }}
                className="h-10 px-4 rounded-[8px] bg-[var(--bg-raised)] border border-[var(--hairline)] text-[13px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                Clear
              </button>
            )}
            <button
              type="submit"
              disabled={loading || (mode === 'file' ? !selectedFile : !content.trim())}
              className="btn-primary inline-flex items-center gap-2 h-10 px-5 rounded-[8px] text-[13px] font-medium disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
            >
              {loading ? (
                <>
                  <Loader2 size={16} className="animate-spin" />
                  <span>Analyzing</span>
                </>
              ) : (
                <span>Run forensic check</span>
              )}
            </button>
          </div>
        </div>
      </form>

      {/* Curated Real-World Scenario Presets */}
      {samples.length > 0 && (
        <div className="mt-5 pt-4 border-t border-[var(--hairline)]">
          <div className="flex items-center gap-2 text-[12px] font-medium text-[var(--text-muted)] mb-2.5">
            <ListChecks size={14} strokeWidth={1.5} />
            <span>Load benchmark scenario</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {samples.map((s) => (
              <button
                key={s.id}
                type="button"
                disabled={loading}
                onClick={() => handleSelectSample(s)}
                title={s.description}
                className="inline-flex items-center gap-2 h-8 px-3 rounded-[6px] bg-[var(--bg-page)] hover:bg-[var(--bg-raised)] border border-[var(--hairline)] text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors cursor-pointer"
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    s.expected_risk.includes('Safe')
                      ? 'bg-[#16a34a]'
                      : s.expected_risk.includes('Critical')
                      ? 'bg-[#dc2626]'
                      : 'bg-[#d97706]'
                  }`}
                />
                <span>{s.title}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  )
}
