# MTP Sentinel AI

![MTP Sentinel AI](assets/mtp-logo.jpg)

**A zero-cost, cloud-first cybersecurity and software-engineering assistant built end-to-end by [Mehdi Torkaman Pari](https://github.com/imlilmehdi).**

MTP — my initials — Sentinel runs as a private Telegram bot on Cloudflare Workers. Send it a website, an APK, a ZIP archive, or source code, and it analyzes the target and explains the findings in simple language: where the problem is, what risk it creates, and how to fix it.

## What it does

- **Website assessment** — send a link and Sentinel checks security headers, cookies, TLS, DNS records (SPF/DMARC/CAA), CORS, redirects, robots/sitemap/security.txt, and exposed paths such as `.env` and `.git`, with SSRF protection.
- **APK static analysis** — permissions, exported components, trackers, hardcoded secrets, weak cryptography, WebView risks, signing and embedded URLs.
- **Code & archive analysis** — secret detection, injection patterns, unsafe deserialization, path traversal, and dependency vulnerability checks against OSV.
- **Deep analysis in GitHub Actions** — Semgrep, Trivy, Gitleaks, Bandit and ESLint for code; JADX/APKTool for Android packages.
- **Daily security digest** — fresh CVEs and advisories summarized in plain language.
- **CTF training engine** — daily practice challenges (web, crypto, forensics, reverse, networking) with recorded hypotheses, verified solutions and lessons learned.
- **Chat-first interface** — natural language in Persian, minimal buttons, job queue with progress, cancellation and Markdown/PDF reports.

## Architecture

```text
Telegram ──webhook──▶ Cloudflare Worker (TypeScript)
                        ├─ Workers AI (chat + reasoning)
                        ├─ KV / Durable Objects (state, memory, jobs)
                        ├─ Queues (async scans & analysis)
                        ├─ Deterministic scanners (web / APK / code)
                        └─ GitHub Actions (deep static analysis)
```

Designed for free tiers: no VPS, no always-on computer, conservative daily quotas so nothing silently becomes a paid resource. Heavy native tools (Nmap, JADX, Nuclei) never pretend to run inside a Worker — they run in GitHub Actions or an optional isolated runner, and the bot says so honestly when they are unavailable.

## Security model

- Owner-only numeric allowlist; strangers are silently ignored.
- Webhook secret validation, SSRF / private-IP / cloud-metadata blocking.
- Active testing only with explicit scope authorization.
- Secrets live in Cloudflare Secrets, never in code or reports.
- No arbitrary shell execution from Telegram.

## Run it yourself

```bash
npm install
npm test
npx wrangler deploy
```

Set the secrets listed in `.dev.vars.example` (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `ADMIN_TELEGRAM_IDS`, optional `GITHUB_TOKEN`), then point your bot webhook at the Worker. See `docs/DEPLOYMENT.md`.

## Author

Built by **Mehdi Torkaman Pari** — Network & Linux Engineer (MikroTik · VoIP · Systems Administration), Tehran.
Website: [mahditorkamanpari.ir](https://mahditorkamanpari.ir) · LinkedIn: [Mehdi Torkaman Pari](https://www.linkedin.com/in/mehdi-torkaman-pari-059478417/)
