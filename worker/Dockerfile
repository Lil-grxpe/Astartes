FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN dpkg --add-architecture i386 && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    unzip \
    xz-utils \
    git \
    python3 \
    python3-pip \
    build-essential \
    gcc \
    g++ \
    file \
    binutils \
    elfutils \
    gdb \
    gdbserver \
    strace \
    ltrace \
    valgrind \
    openjdk-21-jdk \
    golang-go \
    rustc \
    cargo \
    php-cli \
    qemu-user \
    qemu-user-static \
    wine \
    wine32:i386 \
    wine64 \
    xvfb \
    xauth \
    p7zip-full \
    osslsigncode \
    apktool \
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libasound2t64 \
    && rm -rf /var/lib/apt/lists/*

# Node.js 22
RUN curl -fsSL --http1.1 --retry 5 --retry-all-errors https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/*

# Ghidra Headless (NSA official release)
ENV GHIDRA_VERSION=11.3.1
ENV GHIDRA_HOME=/opt/ghidra
ARG GHIDRA_SHA256=""
RUN curl -fsSL --http1.1 --retry 8 --retry-all-errors --retry-delay 5 "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_20250219.zip" -o /tmp/ghidra.zip \
    && if [ -n "$GHIDRA_SHA256" ]; then echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c -; fi \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_* /opt/ghidra \
    && rm -f /tmp/ghidra.zip

RUN useradd --create-home --shell /bin/bash --uid 10001 jedi

WORKDIR /opt/jedi-worker
COPY jedi-worker.mjs /opt/jedi-worker/jedi-worker.mjs
COPY pe_extract.py /opt/jedi-worker/pe_extract.py
COPY ghidra /opt/jedi-worker/ghidra

# Playwright Chromium in shared read-only path for non-root worker execution
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright
RUN npm init -y && npm install playwright && npx playwright install chromium \
    && chmod -R a+rX /opt/playwright \
    && mkdir -p /home/jedi/tools/bin /home/jedi/tools/python/bin /home/jedi/tools/npm/bin /home/jedi/tools/cargo/bin /home/jedi/tools/go \
    && chown -R jedi:jedi /opt/jedi-worker /home/jedi/tools

ENV JEDI_TOOLS_DIR=/home/jedi/tools \
    PIP_TARGET=/home/jedi/tools/python \
    NPM_CONFIG_PREFIX=/home/jedi/tools/npm \
    CARGO_HOME=/home/jedi/tools/cargo \
    GOPATH=/home/jedi/tools/go \
    GOBIN=/home/jedi/tools/bin \
    PYTHONPATH=/home/jedi/tools/python \
    PATH="/home/jedi/tools/bin:/home/jedi/tools/python/bin:/home/jedi/tools/npm/bin:/home/jedi/tools/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

USER jedi
CMD ["node", "/opt/jedi-worker/jedi-worker.mjs"]
