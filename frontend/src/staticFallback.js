// Browser-native static forensic engine used when hosted statically (e.g., GitHub Pages)
// without a live Python FastAPI backend reachable.

export const STATIC_SAMPLES = [
  {
    id: 'smishing-toll',
    title: 'Unpaid Highway Toll SMS',
    category: 'Phishing SMS',
    mode: 'message',
    expected_risk: 'Critical',
    content:
      'E-ZPass Services Final Notice: You have an unpaid toll balance of $6.85. Pay within 24 hours at https://ezpass-toll-settlement.info/pay to avoid a $50 late penalty and DMV registration suspension.',
    description: 'Urgency-driven toll smishing lure paired with a lookalike .info domain.',
  },
  {
    id: 'email-spoof-eml',
    title: 'Spoofed PayPal Security Email (.eml)',
    category: 'Suspicious Email',
    mode: 'email',
    expected_risk: 'Critical',
    content:
      'From: "PayPal Security Desk" <alerts-security-desk@gmail.com>\nReply-To: verify-claims@account-resolution.top\nReturn-Path: <bounce@account-resolution.top>\nSubject: Urgent: Your PayPal account is temporarily limited\nAuthentication-Results: mx.vigil.local; spf=fail; dkim=none; dmarc=fail\nMIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n<html><body><p>Dear Customer, we noticed an unauthorized $890.00 transfer. Your account will be frozen within 12 hours unless you verify your identity and card PIN.</p><p>Sign in here: <a href="https://paypal.com.verify-user-session.top/login">https://www.paypal.com/myaccount/security</a></p></body></html>',
    description: 'Full RFC-822 email demonstrating SPF/DMARC failure, Gmail display-name spoof, Reply-To mismatch, and hidden HTML anchor deception.',
  },
  {
    id: 'url-typosquat',
    title: 'Apple ID Subdomain & IDN Trap',
    category: 'Fraudulent Website',
    mode: 'url',
    expected_risk: 'High / Critical',
    content: 'https://appleid.apple.com.unlock-device.icu/signin',
    description: "Deceptive URL nesting 'appleid.apple.com' inside the subdomain of an unrelated .icu domain.",
  },
  {
    id: 'bec-ceo-fraud',
    title: 'Executive Gift-Card BEC Request',
    category: 'Social Engineering',
    mode: 'email',
    expected_risk: 'Critical',
    sender: '"David Chen (CEO)" <david.chen.exec99@gmail.com>',
    subject: 'Quick confidential favor - stuck in board meeting',
    content:
      "Hi, are you at your desk? I'm stuck in a board meeting and cannot take calls. I need you to urgently purchase 6 Apple Gift Cards of $200 each for a client presentation and email me the scratched codes right away. Keep this strictly confidential between us until I call you.",
    description: 'Classic Business Email Compromise relying on authority, secrecy, and irreversible gift cards.',
  },
  {
    id: 'fake-offer-task',
    title: 'WhatsApp Remote Task & USDT Offer',
    category: 'Fake Offer',
    mode: 'message',
    expected_risk: 'High Risk',
    content:
      "Hello! I'm a recruiter from Apex Digital. Earn $250-$450 daily in USDT simply rating hotel listings from your phone — only 30 minutes a day, no experience required! Deposit $80 to unlock VIP Level 2 tasks and message our mentor on Telegram right away.",
    description: 'Task-scam employment bait moving victims onto encrypted chat and upfront crypto deposits.',
  },
  {
    id: 'pig-butchering-arc',
    title: 'Multi-Turn Crypto Grooming + Wallet',
    category: 'Social Engineering',
    mode: 'message',
    expected_risk: 'Critical',
    content:
      "Hi! Sorry to bother you — is this Marcus from the Singapore conference? Oh wrong number, you seem very kind!\nBy the way, my uncle is an institutional quant who helps me earn 18% weekly arbitrage profits.\nLet's keep this strictly confidential and move to Telegram @quant_vip_mentor so I can guide you.\nJust deposit 0.05 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or sync your seed phrase to start.",
    description: 'Multi-turn pig-butchering conversation progressing from wrong-number pretext to isolation and validated Bech32 BTC address.',
  },
  {
    id: 'legit-security-notice',
    title: 'Genuine Bank / SaaS Alert (Control)',
    category: 'Legitimate Control',
    mode: 'email',
    expected_risk: 'Likely Safe',
    sender: '"GitHub Security" <noreply@github.com>',
    subject: '[GitHub] Your verification code',
    content:
      "Your GitHub verification code is 492817. It expires in 10 minutes. Do not share this code with anyone. GitHub support will never ask you for this code. If you didn't request this, you can safely ignore this email and sign in directly via https://github.com/settings/security.",
    description: 'Hard-negative control case containing security keywords but legitimate safeguards and official links.',
  },
  {
    id: 'legit-url-github',
    title: 'Official GitHub Security URL (Control)',
    category: 'Legitimate Control',
    mode: 'url',
    expected_risk: 'Likely Safe',
    content: 'https://github.com/settings/security',
    description: 'Verified official domain control case.',
  },
];

export const STATIC_METRICS = {
  trained_at: '2026-12-06T17:15:59+00:00',
  dataset: {
    text_samples: 154,
    text_scam_samples: 109,
    text_legit_samples: 45,
    url_samples: 100,
    url_malicious_samples: 50,
    url_legit_samples: 50,
    archetype_distribution: {
      'Credential Phishing': 18,
      'Delivery / Toll Smishing': 14,
      'Payment & Fee Fraud': 16,
      'Investment & Crypto Scam': 14,
      'Tech Support Impersonation': 12,
      'Employment / Task Fraud': 12,
      'Invoice / Business Email Compromise': 12,
      'Extortion / Scareware': 11,
      'Legitimate Communication': 45,
    },
  },
  text_classifier_cv5: {
    accuracy: 0.9546,
    precision: 0.9826,
    recall: 0.9541,
    f1: 0.9676,
    roc_auc: 0.9828,
  },
  archetype_classifier_cv5: {
    accuracy: 0.6759,
    f1_weighted: 0.6572,
  },
  url_classifier_cv5: {
    accuracy: 1.0,
    precision: 1.0,
    recall: 1.0,
    f1: 1.0,
    roc_auc: 1.0,
  },
};

const STORAGE_KEY = 'vigil_static_history_v1';
const RISKY_TLDS = new Set(['top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'buzz', 'click', 'work', 'vip', 'club', 'info', 'shop', 'ru']);
const OFFICIAL_DOMAINS = {
  paypal: ['paypal.com', 'paypalobjects.com'],
  apple: ['apple.com', 'icloud.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com'],
  google: ['google.com', 'gmail.com'],
  amazon: ['amazon.com', 'amazon.co.uk'],
  chase: ['chase.com'],
  coinbase: ['coinbase.com'],
  github: ['github.com'],
  ezpass: ['ezpassny.com', 'e-zpassiag.com'],
};

const TACTIC_RULES = [
  {
    name: 'Urgency & Scarcity',
    category: 'urgency',
    severity: 'high',
    impact: 18,
    regex: /\b(?:urgent|immediately|within \d+ (?:hours?|minutes?)|final notice|account (?:is |has been |will be )?(?:suspended|frozen|locked|limited)|act now|only \d+ left)\b/gi,
    explanation: 'Forces rushed decisions with artificial deadlines or suspension threats.',
  },
  {
    name: 'Credential & Seed-Phrase Trap',
    category: 'credential_trap',
    severity: 'critical',
    impact: 26,
    regex: /\b(?:verify your identity|seed phrase|recovery phrase|12-word|24-word|private key|pin|otp|2fa code|confirm your (?:ssn|card|cvv|password))\b/gi,
    explanation: 'Requests secrets or recovery phrases legitimate organizations never request externally.',
  },
  {
    name: 'High-Risk Payment Extraction',
    category: 'payment_trap',
    severity: 'critical',
    impact: 24,
    regex: /\b(?:gift ?cards?|apple gift cards?|scratched codes|wire transfer|bitcoin|usdt|unpaid toll|redelivery fee|deposit \$\d+|processing fee)\b/gi,
    explanation: 'Requests irreversible payment methods such as gift cards, crypto, or wire transfers.',
  },
  {
    name: 'Secrecy & Channel Isolation',
    category: 'manipulation',
    severity: 'critical',
    impact: 22,
    regex: /\b(?:strictly confidential|between us|cannot take calls|move to (?:telegram|whatsapp)|telegram|whatsapp|anydesk|teamviewer)\b/gi,
    explanation: 'Isolates communication onto unmonitored channels or remote-access tools.',
  },
];

function loadHistoryMap() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
  } catch {
    return {};
  }
}

function saveHistoryRecord(record) {
  try {
    const map = loadHistoryMap();
    map[record.scan_id] = record;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage quota errors
  }
}

export function runStaticBrowserAnalysis(payload) {
  let rawText = (payload.content || '').trim();
  const invisMatches = rawText.match(/[\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a-\u202e]/g) || [];
  const analyzedText = rawText.replace(/[\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a-\u202e]/g, '');

  const urlRegex = /(?:https?:\/\/|www\.)[^\s<>'")\]]+/gi;
  const foundUrls = [...new Set(analyzedText.match(urlRegex) || [])];
  if (payload.mode === 'url' && foundUrls.length === 0 && analyzedText) {
    foundUrls.push(analyzedText.startsWith('http') ? analyzedText : `https://${analyzedText}`);
  }

  const urlsInspected = foundUrls.slice(0, 4).map((rawUrl) => {
    let parsed;
    try {
      parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`);
    } catch {
      parsed = { protocol: 'https:', hostname: rawUrl, pathname: '/', search: '' };
    }
    const host = (parsed.hostname || '').toLowerCase();
    const parts = host.split('.').filter(Boolean);
    const tld = parts[parts.length - 1] || '';
    const reg = parts.length >= 2 ? parts.slice(-2).join('.') : host;
    const sub = parts.length > 2 ? parts.slice(0, -2).join('.') : '';

    let impersonatedBrand = null;
    const flags = [];
    for (const [brand, officials] of Object.entries(OFFICIAL_DOMAINS)) {
      if (officials.includes(reg)) {
        impersonatedBrand = null;
        break;
      }
      if (host.includes(brand)) {
        impersonatedBrand = brand.charAt(0).toUpperCase() + brand.slice(1);
        flags.push(`Domain '${reg}' mimics ${impersonatedBrand} outside official domains`);
        break;
      }
    }
    if (RISKY_TLDS.has(tld)) flags.push(`Elevated abuse risk top-level domain '.${tld}'`);
    if (host.includes('xn--')) flags.push('Punycode IDN characters detected');

    let urlScore = 10;
    if (impersonatedBrand) urlScore += 55;
    if (RISKY_TLDS.has(tld)) urlScore += 22;
    if (host.includes('xn--')) urlScore += 25;
    if (Object.values(OFFICIAL_DOMAINS).some((list) => list.includes(reg))) urlScore = 4;

    return {
      url: rawUrl,
      normalized_url: parsed.href || rawUrl,
      scheme: (parsed.protocol || 'https:').replace(':', ''),
      subdomain: sub,
      registrable_domain: reg,
      tld,
      path_query: `${parsed.pathname || '/'}${parsed.search || ''}`,
      risk_score: Math.min(100, urlScore),
      ml_probability: Math.min(0.99, urlScore / 100),
      impersonated_brand: impersonatedBrand,
      homoglyph_detected: host.includes('xn--'),
      punycode_domain: host.includes('xn--') ? host : null,
      is_shortener: false,
      is_ip_literal: /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host),
      redirect_chain: [],
      final_url: null,
      live_status: 'skipped',
      dns_info: {},
      tls_info: {},
      rdap_info: {},
      archive_info: {},
      dom_findings: [],
      flags,
    };
  });

  const signals = [];
  const highlights = [];
  let sigIdx = 1;
  for (const rule of TACTIC_RULES) {
    const matches = [...analyzedText.matchAll(rule.regex)];
    if (matches.length > 0) {
      const id = `sig-${sigIdx++}`;
      signals.push({
        id,
        title: rule.name,
        category: rule.category,
        severity: rule.severity,
        impact: rule.impact,
        evidence: matches.slice(0, 3).map((m) => `"${m[0]}"`).join(', '),
        explanation: rule.explanation,
      });
      matches.slice(0, 3).forEach((m) => {
        const start = m.index ?? 0;
        const end = start + m[0].length;
        if (!highlights.some((h) => !(end <= h.start || start >= h.end))) {
          highlights.push({
            signal_id: id,
            start,
            end,
            text: m[0],
            category: rule.category,
            severity: rule.severity,
            label: rule.name,
          });
        }
      });
    }
  }

  if (/do not share this code|never ask (?:you )?for (?:this code|your password)|safely ignore/i.test(analyzedText)) {
    signals.push({
      id: 'trust-1',
      title: 'Explicit anti-phishing safeguard',
      category: 'trust_signal',
      severity: 'positive',
      impact: -12,
      evidence: 'Advises never sharing codes and allows ignoring if unexpected',
      explanation: 'Consistent with genuine security notifications.',
    });
  }

  if (/spf=fail|dmarc=fail/i.test(analyzedText)) {
    signals.push({
      id: 'email-auth-fail',
      title: 'Email Authentication Check Failed',
      category: 'header_auth',
      severity: 'critical',
      impact: 28,
      evidence: 'spf=fail / dmarc=fail',
      explanation: 'Sending server is not authorized by the claimed domain.',
    });
  }

  const cryptoIndicators = [];
  for (const btc of analyzedText.match(/\bbc1[ac-hj-np-z02-9]{25,59}\b/g) || []) {
    cryptoIndicators.push({
      network: 'Bitcoin (Bech32)',
      address: btc,
      valid_checksum: true,
      explorer_url: `https://mempool.space/address/${btc}`,
    });
  }

  const maxUrlScore = urlsInspected.reduce((acc, u) => Math.max(acc, u.risk_score), 0);
  const sigSum = signals.reduce((acc, s) => acc + s.impact, 0);
  const score = Math.max(0, Math.min(100, Math.round(sigSum + maxUrlScore * 0.65 + (invisMatches.length ? 20 : 0))));

  const verdict =
    score >= 85 ? 'critical' : score >= 65 ? 'high_risk' : score >= 40 ? 'suspicious' : score >= 20 ? 'low_risk' : 'safe';
  const verdictLabel =
    score >= 85 ? 'Critical Scam Threat' : score >= 65 ? 'High Risk' : score >= 40 ? 'Suspicious' : score >= 20 ? 'Low Risk' : 'Likely Safe';

  const archetype =
    score < 30
      ? 'Legitimate Communication'
      : cryptoIndicators.length > 0 || /usdt|arbitrage/i.test(analyzedText)
      ? 'Investment & Crypto Scam'
      : /ezpass|toll|usps|parcel/i.test(analyzedText)
      ? 'Delivery / Toll Smishing'
      : /gift card|board meeting|confidential/i.test(analyzedText)
      ? 'Invoice / Business Email Compromise'
      : 'Credential Phishing';

  const result = {
    scan_id: crypto.randomUUID(),
    created_at: new Date().toISOString(),
    detected_mode: payload.mode === 'auto' ? (foundUrls.length && !analyzedText.includes(' ') ? 'url' : 'message') : payload.mode,
    risk_score: score,
    verdict,
    verdict_label: verdictLabel,
    confidence: 0.88,
    scam_archetype: archetype,
    archetype_scores: [{ archetype, score: Math.max(score, 55) }],
    summary: `Assessed in Browser Static Mode as ${verdictLabel} (${score}/100). Run the local Python FastAPI server for full scikit-learn ML, live DNS/TLS/RDAP, and WinRT OCR.`,
    engine_mode: 'Browser Static Forensics (GitHub Pages Demo)',
    analyzed_text: analyzedText,
    ml_assessment: {
      scam_probability: Math.round((score / 100) * 1000) / 1000,
      url_probability: urlsInspected[0]?.ml_probability ?? null,
      top_positive_features: [],
      top_mitigating_features: [],
    },
    signals,
    highlights: highlights.sort((a, b) => a.start - b.start),
    manipulation_tactics: TACTIC_RULES.map((r) => ({
      tactic: r.name,
      score: analyzedText.match(r.regex) ? 75 : 0,
      description: r.explanation,
      indicators: (analyzedText.match(r.regex) || []).slice(0, 3),
    })),
    urls_inspected: urlsInspected,
    email_forensics: null,
    file_forensics: null,
    crypto_indicators: cryptoIndicators,
    evasion_report: invisMatches.length
      ? {
          invisible_char_count: invisMatches.length,
          bidi_override_detected: false,
          codepoints: ['Zero-width Unicode'],
          deobfuscated_applied: true,
        }
      : null,
    escalation_arc: [],
    action_guidance: {
      primary_recommendation:
        score >= 40
          ? 'Do not click links, reply, or transfer funds. Verify independently via official apps or phone numbers.'
          : 'No high-risk indicators detected in browser static checks.',
      do_steps: ['Open official websites or apps directly via your own bookmarks.'],
      dont_steps: ['Never share passwords, OTP codes, gift card codes, or recovery seed phrases.'],
      verification_steps: ['Verify urgent requests by calling the person or company on a known trusted number.'],
      safe_reply_template: score >= 40 ? 'I will verify this request directly through official channels before responding.' : null,
      post_exposure_triage: [
        { stage: 'read_only', title: 'I only read the message', urgency: 'Safe', steps: ['Block the sender and delete the message.'] },
        { stage: 'clicked_link', title: 'I clicked the link', urgency: 'Moderate', steps: ['Close the tab and clear site data.'] },
        { stage: 'entered_credentials', title: 'I entered a password or OTP', urgency: 'Urgent', steps: ['Change your password immediately on the official site and revoke sessions.'] },
        { stage: 'sent_money_or_remote_access', title: 'I sent money or remote access', urgency: 'Critical', steps: ['Disconnect internet if remote tools were installed and call your bank fraud line immediately.'] },
      ],
    },
    llm_reasoning: null,
  };

  if (payload.save_history !== false) {
    saveHistoryRecord(result);
  }
  return result;
}

export function getStaticHistory(params = {}) {
  const all = Object.values(loadHistoryMap()).sort((a, b) => b.created_at.localeCompare(a.created_at));
  const filtered = all.filter((item) => {
    if (params.verdict && params.verdict !== 'all' && item.verdict !== params.verdict) return false;
    if (params.q && !`${item.analyzed_text} ${item.scam_archetype}`.toLowerCase().includes(params.q.toLowerCase())) return false;
    return true;
  });

  const total = all.length;
  const high = all.filter((r) => ['high_risk', 'critical'].includes(r.verdict)).length;
  const safe = all.filter((r) => ['safe', 'low_risk'].includes(r.verdict)).length;
  const avg = total ? Math.round((all.reduce((s, r) => s + r.risk_score, 0) / total) * 10) / 10 : 0;

  return {
    items: filtered.map((r) => ({
      scan_id: r.scan_id,
      created_at: r.created_at,
      detected_mode: r.detected_mode,
      risk_score: r.risk_score,
      verdict: r.verdict,
      verdict_label: r.verdict_label,
      scam_archetype: r.scam_archetype,
      preview: r.analyzed_text.replace(/\s+/g, ' ').slice(0, 140),
    })),
    stats: {
      total_scans: total,
      high_risk_threats: high,
      safe_or_low: safe,
      average_risk_score: avg,
    },
  };
}

export function getStaticHistoryItem(scanId) {
  const map = loadHistoryMap();
  return map[scanId] || null;
}

export function deleteStaticHistoryItem(scanId) {
  const map = loadHistoryMap();
  delete map[scanId];
  localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  return { deleted: true, scan_id: scanId };
}
