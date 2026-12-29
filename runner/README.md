# MTP Sentinel Runner — isolated execution service

Authenticated HTTP service that runs **allowlisted** security/dev tools in
per-job temporary workspaces. This is the Phase-4 runner the Cloudflare Worker
talks to (`RUNNER_API_URL` + `RUNNER_AUTH_SECRET`); the Worker itself never
executes untrusted code or scanners.

> **Status: built and unit-tested locally, NOT deployed.** The dev VM has no
> Docker, so the image has never been built here — first real build must
> verify tool versions/download URLs (all pinned via build args) and run a
> smoke test per tool. Nothing in this folder deploys anything by itself.

## Tools (allowlist — no arbitrary shell, no client-supplied flags)

| Tool | Input | Limits baked in |
|---|---|---|
| `nmap` | `target` (single public host), `ports` (≤100), `profile: ports\|service` | `-sT -Pn --open -T3`, no `--script`, no CIDR/ranges/lists |
| `nikto` | `url`, `tuning` (1–6 chars of `0-9a-e`) | `-nointeractive -maxtime`, txt output |
| `nuclei` | `url`, `template` (category), `severity` | categories: technologies/exposures/misconfiguration/cves/ssl; rate-limit 20, no interactsh, no redirects, no code templates |
| `semgrep` | `files[]`, `config` (`p/default` etc.) or uploaded `rulesPath` | `--json --metrics=off`, max target 1 MB |
| `trivy` | `files[]` | `trivy fs` only (vuln/secret/misconfig), no image/remote scans |
| `jadx` | one uploaded `.apk`, `deobf`, `noRes` | returns output file listing (≤200) |
| `apktool` | one uploaded `.apk`, `noSrc` | returns output file listing (≤200) |
| `playwright-screenshot` | `url`, `width/height` 320–1920, `fullPage`, `waitMs` ≤10 s | fixed script, PNG artifact ≤2 MB base64, private subresources aborted |
| `python` | `code` or `entrypoint`+`files[]` | `python3 -I`, no pip installs |
| `node` | `code` or `entrypoint`+`files[]` | heap capped 512 MB, no npm installs |

Unknown tools, unknown fields, raw `args`/`env`/shell strings → `400`.
Every argv is constructed server-side in `src/tools.js` from validated enums.

## API

```
GET  /health          -> {ok:true}            (unauthenticated, minimal)
GET  /tools           -> tool registry        (Bearer auth)
POST /run             -> run one job          (Bearer auth, JSON)
```

Auth: `Authorization: Bearer <RUNNER_AUTH_SECRET>`, compared timing-safely
(SHA-256 digests + `crypto.timingSafeEqual`). The server **refuses to start**
without a secret of ≥32 chars; with no secret configured the API fails closed
(`503`). The secret is never passed into child-process environments.

```bash
export RUNNER_AUTH_SECRET=$(openssl rand -hex 32)
curl -s localhost:8787/health
curl -s -H "Authorization: Bearer $RUNNER_AUTH_SECRET" localhost:8787/tools
curl -s -H "Authorization: Bearer $RUNNER_AUTH_SECRET" -H 'content-type: application/json' \
  -d '{"tool":"nmap","target":"example.com","ports":"80,443"}' localhost:8787/run
curl -s -H "Authorization: Bearer $RUNNER_AUTH_SECRET" -H 'content-type: application/json' \
  -d '{"tool":"python","code":"print(1+1)"}' localhost:8787/run
# files: {"tool":"semgrep","files":[{"path":"src/app.py","contentBase64":"..."}]}
```

Response: `{jobId, tool, status: completed|timeout|spawn_error, exitCode,
stdout, stderr, truncated, durationMs, artifact?}`. A tool exiting non-zero is
still HTTP 200 — inspect `exitCode`. Validation → 400, auth → 401, busy → 429,
oversized body → 413.

## Safety model

- **Per-job workspace** under `/tmp/runner-jobs/<uuid>` (tmpfs in compose),
  deleted in a `finally` after every job. Uploaded paths are validated
  (relative, no traversal/backslash/absolute, depth/length caps, duplicate
  rejection, realpath containment check).
- **No shell**: `spawn(cmd, args, {shell:false})`, scrubbed env (no inherited
  secrets), stdin closed, own process group.
- **Timeouts**: per-tool defaults/maxima (60–900 s); client `timeoutSec` must
  be within bounds. Timeout kills the whole process group (TERM → KILL).
- **Output caps**: 256 KB per stream kept (`truncated:true` beyond), pipes
  keep draining, runaway producers killed at 16 MB total.
- **Concurrency**: max 2 jobs (configurable), excess → `429`, no unbounded queue.
- **Body/file caps**: 64 MB body, 50 MB total uploaded files, 100 files,
  256 KB inline code, 2 MB screenshot artifact.
- **SSRF / private-IP block** for network tools: http/https only, no embedded
  credentials, hostnames must be FQDNs (no `localhost`/`.local`/`.internal`/…,
  no integer/hex IP encodings), IP literals must be public, and **every** DNS
  answer must be public (blocks rebinding-style mixed answers). Reserved
  ranges covered: RFC1918, loopback, link-local incl. `169.254.169.254`,
  CGNAT, documentation/benchmark/multicast, IPv6 loopback/ULA/link-local/
  multicast/NAT64/Teredo and IPv4-mapped forms.
- **Audit log**: one JSON line per job/auth-failure to stdout — job id, tool,
  target **host only** (never path/query), status, exit code, duration, file
  count/bytes. Never the secret, code, or file contents.

### Honest limitations

- **Code execution is RCE by design** for whoever holds the secret. The
  container is the boundary; a kernel/container escape is out of scope here.
  For hostile multi-tenant code you'd want gVisor/Kata/Firecracker per job.
- **DNS-rebinding TOCTOU**: we validate DNS answers, then the tool re-resolves.
  A hostile authoritative server could answer differently the second time.
  The real backstop is egress firewalling (below). Nuclei redirects are
  disabled and the screenshot helper aborts private subresources to shrink
  this, but they don't eliminate it.
- **Chromium runs with `--no-sandbox`** because compose drops all capabilities
  + `no-new-privileges`, which breaks Chromium's userns sandbox. Trade-off:
  weaker browser sandbox, stronger container. Revisit if you run with a
  seccomp/userns profile that lets Chromium sandbox itself.
- **Semgrep registry configs (`p/...`) and Trivy DB updates need egress** on
  first use; in a no-egress deployment use an uploaded `rulesPath` and expect
  Trivy vuln DB staleness/failure. Tool versions in the Dockerfile are pinned
  but unverified until first build; optional `*_SHA256` build args enable
  checksum verification.
- **Only scan what you're authorized to scan.** The runner enforces technical
  limits (single host, rate limits), not legal scope — the Worker/bot layer
  must confirm written scope before calling network tools.

## Network policy

Scanners need outbound internet, so the compose network is a normal bridge,
and the API port binds to `127.0.0.1` on the host only. Required host/cloud
egress rules for the container: **drop** traffic to `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`,
`100.64.0.0/10`, `::1/128`, `fc00::/7`, `fe80::/10`; rate-limit the rest.
If a deployment only runs code/APK/static jobs, set `internal: true` on the
compose network to cut egress entirely (semgrep registry configs and trivy
DB updates will then fail — use uploaded rules / pre-seeded cache).

For remote access from the Worker, put TLS in front: Cloudflare Tunnel
(`cloudflared`) to `127.0.0.1:8787` is the simplest fit for this project
(no inbound ports, works behind NAT). Never expose 8787 raw to the internet.

## Run locally (no Docker)

```bash
cd runner
RUNNER_AUTH_SECRET=$(openssl rand -hex 32) npm start   # needs tools on PATH for scanner jobs
npm test                                                # mock-exec unit tests + real python/node
```

`npm test` needs only Node ≥20 (python3 for the real-executor tests). The
Playwright dependency in `package.json` is for the image; tests mock it.

## Deploy options & rough costs (estimates — verify current pricing)

| Option | Fit | Rough cost* |
|---|---|---|
| Existing home/office machine + Cloudflare Tunnel | Cheapest; uptime = that machine; scanners egress from your IP (scope/ISP ToS!) | ~$0 + electricity |
| Small VPS (Hetzner/Contabo/etc., 2 vCPU/4 GB) + compose + Tunnel or TLS proxy | Best default: always-on, isolated IP, full egress firewall control | ~€4–10/mo |
| Fly.io Machines (scale-to-zero possible) | Managed containers, per-second billing; cold starts, egress rules are DIY | ~$5–20/mo depending on usage |
| Cloudflare Containers/Sandbox (with the Worker) | Tightest integration, no separate host; check plan/availability and per-instance limits, scanner egress policy | Workers paid plan + container usage; verify |
| AWS Fargate / GCP Cloud Run | Fine technically; long jobs (≤900 s), image size, and egress control make it more ceremony than a VPS | pay-per-use, often $10+/mo at steady use |

\* Order-of-magnitude only, from general knowledge at writing time — not
quotes. Check the provider's current pricing and, for scanners, their
acceptable-use policy before deploying.

Recommended: small VPS + `docker compose up -d --build` + Cloudflare Tunnel +
egress firewall rules above. Then set `RUNNER_API_URL` and
`RUNNER_AUTH_SECRET` as Worker secrets and flip the tool registry in
`src/execution/runner-interface.ts` to available (separate change, not done here).

## Files

```
Dockerfile            debian:bookworm-slim, nmap/nikto/jadx/apktool/semgrep/nuclei/trivy/playwright+chromium/python/node/git
docker-compose.yml    read-only rootfs, tmpfs /tmp, cap_drop ALL, no-new-privileges, mem/cpu/pids limits, localhost bind
src/server.js         entry, fail-closed secret check, graceful shutdown
src/app.js            HTTP API, auth, job lifecycle, audit, artifacts
src/tools.js          allowlist registry + argv builders
src/validate.js       SSRF/IP/DNS, ports, path validation
src/executor.js       spawn (no shell), timeout/group-kill, output caps, env scrub
scripts/screenshot.mjs  fixed Playwright screenshot helper
tests/runner.test.js  node --test, mock executor + real python/node cases
```
