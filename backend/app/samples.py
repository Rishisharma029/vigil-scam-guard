from __future__ import annotations

from app.schemas import SampleScenario

CURATED_SAMPLES: list[SampleScenario] = [
    SampleScenario(
        id="smishing-toll",
        title="Unpaid Highway Toll SMS",
        category="Phishing SMS",
        mode="message",
        expected_risk="Critical",
        content=(
            "E-ZPass Services Final Notice: You have an unpaid toll balance of $6.85. "
            "Pay within 24 hours at https://ezpass-toll-settlement.info/pay to avoid a $50 late penalty "
            "and DMV registration suspension."
        ),
        description="Urgency-driven toll smishing lure paired with a lookalike .info domain.",
    ),
    SampleScenario(
        id="email-spoof-eml",
        title="Spoofed PayPal Security Email (.eml)",
        category="Suspicious Email",
        mode="email",
        expected_risk="Critical",
        content=(
            "From: \"PayPal Security Desk\" <alerts-security-desk@gmail.com>\n"
            "Reply-To: verify-claims@account-resolution.top\n"
            "Return-Path: <bounce@account-resolution.top>\n"
            "Subject: Urgent: Your PayPal account is temporarily limited\n"
            "Authentication-Results: mx.vigil.local; spf=fail; dkim=none; dmarc=fail\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/html; charset=utf-8\n\n"
            "<html><body>"
            "<p>Dear Customer, we noticed an unauthorized $890.00 transfer. "
            "Your account will be frozen within 12 hours unless you verify your identity and card PIN.</p>"
            "<p>Sign in here: <a href=\"https://paypal.com.verify-user-session.top/login\">https://www.paypal.com/myaccount/security</a></p>"
            "</body></html>"
        ),
        description="Full RFC-822 email demonstrating SPF/DMARC failure, Gmail display-name spoof, Reply-To mismatch, and hidden HTML anchor deception.",
    ),
    SampleScenario(
        id="url-typosquat",
        title="Apple ID Subdomain & IDN Trap",
        category="Fraudulent Website",
        mode="url",
        expected_risk="High / Critical",
        content="https://appleid.apple.com.unlock-device.icu/signin",
        description="Deceptive URL nesting 'appleid.apple.com' inside the subdomain of an unrelated .icu domain.",
    ),
    SampleScenario(
        id="bec-ceo-fraud",
        title="Executive Gift-Card BEC Request",
        category="Social Engineering",
        mode="email",
        expected_risk="Critical",
        sender="\"David Chen (CEO)\" <david.chen.exec99@gmail.com>",
        subject="Quick confidential favor - stuck in board meeting",
        content=(
            "Hi, are you at your desk? I'm stuck in a board meeting and cannot take calls. "
            "I need you to urgently purchase 6 Apple Gift Cards of $200 each for a client presentation "
            "and email me the scratched codes right away. Keep this strictly confidential between us until I call you."
        ),
        description="Classic Business Email Compromise relying on authority, secrecy, and irreversible gift cards.",
    ),
    SampleScenario(
        id="fake-offer-task",
        title="WhatsApp Remote Task & USDT Offer",
        category="Fake Offer",
        mode="message",
        expected_risk="High Risk",
        content=(
            "Hello! I'm a recruiter from Apex Digital. Earn $250-$450 daily in USDT simply rating hotel listings "
            "from your phone — only 30 minutes a day, no experience required! Deposit $80 to unlock VIP Level 2 "
            "tasks and message our mentor on Telegram right away."
        ),
        description="Task-scam employment bait moving victims onto encrypted chat and upfront crypto deposits.",
    ),
    SampleScenario(
        id="tech-support-callback",
        title="Fake Geek Squad Auto-Renewal",
        category="Social Engineering",
        mode="message",
        expected_risk="High Risk",
        content=(
            "Geek Squad Billing Notice: $449.99 will be auto-debited from your checking account today for 3-Year Protection. "
            "If you did not authorize this charge, call our cancellation desk immediately at +1-800-555-0148 and install "
            "AnyDesk so our agent can process your refund."
        ),
        description="Callback phishing combining billing panic with remote-access tool installation.",
    ),
    SampleScenario(
        id="pig-butchering-arc",
        title="Multi-Turn Crypto Grooming + Wallet",
        category="Social Engineering",
        mode="message",
        expected_risk="Critical",
        content=(
            "Hi! Sorry to bother you — is this Marcus from the Singapore conference? Oh wrong number, you seem very kind!\n"
            "By the way, my uncle is an institutional quant who helps me earn 18% weekly arbitrage profits.\n"
            "Let's keep this strictly confidential and move to Telegram @quant_vip_mentor so I can guide you.\n"
            "Just deposit 0.05 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or sync your seed phrase to start."
        ),
        description="Multi-turn pig-butchering conversation progressing from wrong-number pretext to isolation and validated Bech32 BTC address.",
    ),
    SampleScenario(
        id="legit-security-notice",
        title="Genuine Bank / SaaS Alert (Control)",
        category="Legitimate Control",
        mode="email",
        expected_risk="Likely Safe",
        sender="\"GitHub Security\" <noreply@github.com>",
        subject="[GitHub] Your verification code",
        content=(
            "Your GitHub verification code is 492817. It expires in 10 minutes. "
            "Do not share this code with anyone. GitHub support will never ask you for this code. "
            "If you didn't request this, you can safely ignore this email and sign in directly via https://github.com/settings/security."
        ),
        description="Hard-negative control case containing security keywords but legitimate safeguards and official links.",
    ),
    SampleScenario(
        id="legit-url-github",
        title="Official GitHub Security URL (Control)",
        category="Legitimate Control",
        mode="url",
        expected_risk="Likely Safe",
        content="https://github.com/settings/security",
        description="Verified official domain for live DNS, TLS certificate, and RDAP age inspection.",
    ),
]
