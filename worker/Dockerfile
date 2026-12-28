# Jedi-REA Lean Core Worker — minimal image (no Chromium/Playwright, no Wine, no Ghidra, no Go/Rust)
# For Ghidra/JADX/Wine/Go/Rust/QEMU, build worker/Dockerfile.heavy via `--profile heavy`.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    python3 \
    python3-pip \
    file \
    binutils \
    elfutils \
    gdb \
    strace \
    p7zip-full \
    osslsigncode \
    yara \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Node.js 22
RUN curl -fsSL --http1.1 --retry 5 --retry-all-errors https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash --uid 10001 jedi

WORKDIR /opt/jedi-worker
COPY jedi-worker.mjs /opt/jedi-worker/jedi-worker.mjs
COPY pe_extract.py /opt/jedi-worker/pe_extract.py
COPY ghidra /opt/jedi-worker/ghidra

RUN mkdir -p /home/jedi/tools/bin /home/jedi/tools/python/bin \
    && chown -R jedi:jedi /opt/jedi-worker /home/jedi/tools

ENV JEDI_TOOLS_DIR=/home/jedi/tools \
    PIP_TARGET=/home/jedi/tools/python \
    PYTHONPATH=/home/jedi/tools/python \
    PATH="/home/jedi/tools/bin:/home/jedi/tools/python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

USER jedi
CMD ["node", "/opt/jedi-worker/jedi-worker.mjs"]
