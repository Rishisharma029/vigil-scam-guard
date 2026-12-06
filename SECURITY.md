# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Built-In Security Boundaries

Vigil inspects untrusted user-submitted URLs, email payloads, PDFs, and screenshots. The backend enforces the following defenses:

1. **SSRF Protection (`is_ssrf_safe_host`)**: Before any DNS, TLS, or HTTP fetch, hostnames and direct IP literals are resolved and checked with Python's `ipaddress` module to reject loopback (`127.0.0.0/8`, `::1`), RFC-1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`), multicast, and reserved ranges.
2. **Hop-by-Hop Redirect Guard**: Outbound HTTP fetches disable automatic redirects (`follow_redirects=False`) and re-validate every `Location` target against the SSRF guard up to a maximum of 5 hops, capped at `512 KB` per response body.
3. **Zero Browser Execution of Untrusted Links**: Websites are inspected passively via HTTP/DOM parsing (`BeautifulSoup`) rather than executing untrusted JavaScript inside a headless browser.
4. **Local-First Processing & Key Safety**: All core ML classification, OCR, QR decoding, and SQLite persistence operate locally. Optional external LLM keys entered in the UI stay transient in browser session state and are never stored on disk or logged.

## Reporting a Vulnerability

If you discover a security vulnerability (for example, an SSRF bypass, parser crash, or XSS vector in rendered evidence), please report it privately rather than opening a public issue:

- **Email**: `i.rishisharma2007@gmail.com`
- **GitHub**: Use private Security Advisories on this repository when available.

Please include reproduction steps, affected component paths, and potential impact. We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
