# Reproducible Jedi headless API control plane and Système 1 sandbox.
FROM node:22-bookworm-slim AS runtime

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3000
ENV JEDI_STORE_DIR=/var/lib/jedi

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gcc \
      g++ \
      gdb \
      python3 \
      binutils \
      util-linux \
      strace \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package*.json ./
RUN if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi

COPY tsconfig.json tsconfig.json
COPY server.ts server.ts
COPY cli ./cli
COPY server ./server
COPY src ./src
COPY worker ./worker
COPY scripts ./scripts

RUN groupadd --gid 10001 jedi \
    && useradd --create-home --shell /bin/bash --uid 10001 --gid 10001 jedi \
    && mkdir -p /var/lib/jedi \
    && chmod 700 /var/lib/jedi \
    && chown -R jedi:jedi /var/lib/jedi /app

EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD curl -fsS http://127.0.0.1:3000/api/health >/dev/null || exit 1

USER jedi
CMD ["npm", "start"]
