# MTP Sentinel AI

![MTP Sentinel AI](assets/mtp-logo.jpg)

Owner-only cybersecurity and software-engineering assistant built end-to-end by **Mehdi Torkaman Pari**. MTP are the author's initials.

Sentinel runs as a private Telegram bot on Cloudflare Workers. It can assess a website passively, statically analyze APKs and code archives, dispatch deeper static analysis to GitHub Actions, summarize security updates, and provide CTF practice. Findings are explained in simple Persian: where the problem is, what risk it creates, and how to fix it.

> This is a personal, owner-only system, not a public scanning service. Analyze only systems and files you own or are explicitly authorized to test.

## Features

- **Passive website assessment** — security headers, cookies, TLS, DNS records (SPF/DMARC/CAA), CORS, redirects, `robots.txt`, sitemap, `security.txt`, and exposed paths such as `.env` and `.git`, with SSRF protections.
- **APK static analysis** — permissions, exported components, trackers, hardcoded-secret patterns, weak-cryptography patterns, WebView risks, signing information and embedded URLs.
- **Code and archive analysis** — secret patterns, injection patterns, unsafe deserialization, path traversal and dependency checks against OSV.
- **GitHub Actions deep analysis** — Semgrep, Trivy, Gitleaks, Bandit and ESLint for code; JADX/APKTool workflows for Android packages.
- **Security digest and CTF practice** — CVE/advisory summaries and deterministic practice challenges with recorded progress.
- **Chat-first operation** — Persian natural language, glass-button menus, a job queue, cancellation, and Markdown/PDF reports.

## Architecture

```text
Telegram --webhook--> Cloudflare Worker (TypeScript)
                        |- Workers AI (chat and reasoning)
                        |- KV / Durable Objects (state, memory, jobs)
                        |- Queues (asynchronous analysis)
                        |- Deterministic scanners (web / APK / code)
                        `- GitHub Actions (deep static analysis)
```

Heavy native tools do not run inside a Worker. They run in GitHub Actions or in the optional isolated runner under [`runner/`](runner/). If the runner is not configured, runner-backed tools report that honestly instead of fabricating output.

## Technologies

TypeScript, Cloudflare Workers, Workers AI, KV, Durable Objects, Queues, Telegram Bot API and GitHub Actions. Optional bindings and fallbacks are documented in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) and [`docs/ZERO_COST.md`](docs/ZERO_COST.md).

## Project structure

```text
src/          Worker, Telegram handling, scanners, AI routing, reports and storage
tests/        Worker and analysis tests
docs/         Deployment, security model and free-tier limits
runner/       Optional isolated runner service and its tests
migrations/   Optional D1 schema migrations
.github/      Code- and APK-analysis workflows
```

## Installation and configuration

Prerequisites: Node.js, a Cloudflare account, Wrangler, and a Telegram bot created through BotFather.

```bash
npm install
npm test
npm run typecheck
npm run bundle
```

Before deployment, review [`wrangler.jsonc`](wrangler.jsonc) and replace every placeholder resource ID with resources in your own Cloudflare account. The committed configuration is the author's deployment shape, not a one-command installer: optional D1, R2, KV, Queue and Durable Object bindings must exist or be removed according to the fallback behavior documented in `docs/DEPLOYMENT.md`.

Set secrets through Wrangler or the Cloudflare dashboard, never in Git:

- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_WEBHOOK_SECRET`
- `ADMIN_TELEGRAM_IDS`
- Optional: `GITHUB_TOKEN`, `GITHUB_REPO`
- Optional runner pair: `RUNNER_API_URL` and `RUNNER_API_SECRET`

See [`.dev.vars.example`](.dev.vars.example) for names only. After configuring resources and secrets:

```bash
npx wrangler deploy
```

Then register the Telegram webhook with the same webhook secret and verify the bot's status view. Do not assume a successful deploy proves every optional binding is connected.

## Current limitations

- The isolated heavy-tool runner is optional and is not available merely because its source is present; it must be deployed and configured separately.
- The APK GitHub Actions workflow expects an APK artifact from a previous run of the same repository. A general trusted uploader for that artifact is not implemented, so that path is not end-to-end for arbitrary new APKs.
- Free-tier CPU, AI, storage and Actions quotas apply. R2 and other services can have billing behavior outside their free allowances; review `docs/ZERO_COST.md` before enabling them.
- Static analysis finds patterns and evidence; it does not prove exploitability or replace manual review.

## Security considerations

- Numeric owner allowlist; strangers are silently ignored.
- Webhook secret validation and SSRF/private-address/cloud-metadata blocking.
- Active testing requires explicit scope authorization.
- Secrets belong in Cloudflare Secrets, never in code, reports or artifacts.
- No arbitrary shell execution is exposed through Telegram.
- Analysis reports and workflow artifacts may contain sensitive code fragments and should be handled as private.

See [`docs/SECURITY.md`](docs/SECURITY.md).

## Roadmap

- Complete a trusted artifact path for APK deep analysis.
- Keep reducing false positives in deterministic scanners.
- Improve report clarity without hiding technical evidence.
- Pin third-party Actions and tool images more strictly before team or production reliance.

## Author

Mehdi Torkaman Pari — Network Engineer & Infrastructure Specialist (MikroTik, Linux, VoIP and systems administration), Tehran.  
Website: [mahditorkamanpari.ir](https://mahditorkamanpari.ir) · LinkedIn: [Mehdi Torkaman Pari](https://www.linkedin.com/in/mehdi-torkaman-pari-059478417/)

## License

No license file is included. The source is published for portfolio review; reuse requires the author's permission.
