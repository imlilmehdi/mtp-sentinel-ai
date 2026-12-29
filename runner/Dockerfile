# MTP Sentinel isolated runner.
# Debian slim + allowlisted tools. Versions are pinned via build args so they
# can be bumped/verified at first build (image was NOT built in the dev VM:
# no Docker there — verify versions/checksums on first real build).
FROM node:22-bookworm-slim AS nodebin

FROM debian:bookworm-slim

ARG JADX_VERSION=1.5.1
ARG APKTOOL_VERSION=2.11.1
ARG NUCLEI_VERSION=3.3.7
ARG TRIVY_VERSION=0.58.2
ARG SEMGREP_VERSION=1.100.0
# Optional integrity checks: pass --build-arg NUCLEI_SHA256=... etc. If set,
# the download is verified; if empty, only HTTPS transport integrity applies.
ARG NUCLEI_SHA256=""
ARG TRIVY_SHA256=""
ARG JADX_SHA256=""
ARG TARGETARCH

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    HOME=/home/runner

# Node runtime (from the official slim image) — avoids old Debian nodejs.
COPY --from=nodebin /usr/local/bin/node /usr/local/bin/node
COPY --from=nodebin /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl unzip git \
      nmap nikto \
      python3 python3-venv \
      default-jre-headless \
 && rm -rf /var/lib/apt/lists/*

# --- jadx ---
RUN curl -fsSL -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && if [ -n "$JADX_SHA256" ]; then echo "$JADX_SHA256  /tmp/jadx.zip" | sha256sum -c -; fi \
 && mkdir -p /opt/jadx && unzip -q /tmp/jadx.zip -d /opt/jadx \
 && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
 && rm /tmp/jadx.zip

# --- apktool ---
RUN mkdir -p /opt/apktool \
 && curl -fsSL -o /opt/apktool/apktool.jar \
      "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
 && printf '#!/bin/sh\nexec java -jar /opt/apktool/apktool.jar "$@"\n' > /usr/local/bin/apktool \
 && chmod +x /usr/local/bin/apktool

# --- nuclei + trivy (arch-aware) ---
RUN case "$TARGETARCH" in \
      amd64) NUCLEI_ARCH=amd64; TRIVY_ARCH=64bit ;; \
      arm64) NUCLEI_ARCH=arm64; TRIVY_ARCH=ARM64 ;; \
      *) echo "unsupported arch: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}.zip" \
 && if [ -n "$NUCLEI_SHA256" ]; then echo "$NUCLEI_SHA256  /tmp/nuclei.zip" | sha256sum -c -; fi \
 && unzip -q -o /tmp/nuclei.zip nuclei -d /usr/local/bin && rm /tmp/nuclei.zip \
 && curl -fsSL -o /tmp/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" \
 && if [ -n "$TRIVY_SHA256" ]; then echo "$TRIVY_SHA256  /tmp/trivy.tar.gz" | sha256sum -c -; fi \
 && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && rm /tmp/trivy.tar.gz \
 && chmod +x /usr/local/bin/nuclei /usr/local/bin/trivy

# --- semgrep (isolated venv) ---
RUN python3 -m venv /opt/semgrep-venv \
 && /opt/semgrep-venv/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" \
 && ln -s /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep

# --- app + Playwright Chromium ---
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund \
 && npx playwright install --with-deps chromium \
 && rm -rf /var/lib/apt/lists/* /root/.cache
COPY src ./src
COPY scripts ./scripts

# Non-root runtime user; root filesystem is mounted read-only by compose,
# per-job workspaces live on a tmpfs at /tmp.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin runner \
 && mkdir -p /tmp/runner-jobs \
 && chown -R runner:runner /app /tmp/runner-jobs /ms-playwright
USER runner

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "src/server.js"]
